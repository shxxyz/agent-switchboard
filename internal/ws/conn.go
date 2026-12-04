package ws

import (
	"bufio"
	"crypto/rand"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	wsGUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

	OpContinuation = 0x0
	OpText         = 0x1
	OpBinary       = 0x2
	OpClose        = 0x8
	OpPing         = 0x9
	OpPong         = 0xA

	maxFramePayload = 2 * 1024 * 1024 // 2 MiB
)

// Conn is a clean, zero-dependency RFC 6455 WebSocket connection.
type Conn struct {
	netConn  net.Conn
	br       *bufio.Reader
	bw       *bufio.Writer
	isClient bool
	writeMu  sync.Mutex
	closed   bool
}

// Upgrade performs an RFC 6455 server-side HTTP -> WebSocket handshake.
func Upgrade(w http.ResponseWriter, r *http.Request) (*Conn, error) {
	if !strings.EqualFold(r.Header.Get("Upgrade"), "websocket") {
		http.Error(w, "missing Upgrade: websocket header", http.StatusUpgradeRequired)
		return nil, errors.New("missing Upgrade: websocket")
	}
	if !headerContainsToken(r.Header.Get("Connection"), "upgrade") {
		http.Error(w, "missing Connection: Upgrade header", http.StatusBadRequest)
		return nil, errors.New("missing Connection: Upgrade")
	}
	key := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if key == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, errors.New("missing Sec-WebSocket-Key")
	}

	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "websocket hijack unsupported", http.StatusInternalServerError)
		return nil, errors.New("http.Hijacker not supported")
	}
	netConn, rw, err := hj.Hijack()
	if err != nil {
		return nil, fmt.Errorf("hijack: %w", err)
	}

	accept := computeAcceptKey(key)
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		_ = netConn.Close()
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		_ = netConn.Close()
		return nil, err
	}

	return &Conn{
		netConn:  netConn,
		br:       rw.Reader,
		bw:       rw.Writer,
		isClient: false,
	}, nil
}

// Dial connects as an RFC 6455 WebSocket client (used in integration tests and CLI tools).
func Dial(hostPort, path string, headers http.Header) (*Conn, error) {
	nc, err := net.DialTimeout("tcp", hostPort, 5*time.Second)
	if err != nil {
		return nil, err
	}
	var nonce [16]byte
	_, _ = rand.Read(nonce[:])
	secKey := base64.StdEncoding.EncodeToString(nonce[:])

	var req strings.Builder
	req.WriteString("GET " + path + " HTTP/1.1\r\n")
	req.WriteString("Host: " + hostPort + "\r\n")
	req.WriteString("Upgrade: websocket\r\n")
	req.WriteString("Connection: Upgrade\r\n")
	req.WriteString("Sec-WebSocket-Key: " + secKey + "\r\n")
	req.WriteString("Sec-WebSocket-Version: 13\r\n")
	for k, vals := range headers {
		for _, v := range vals {
			req.WriteString(k + ": " + v + "\r\n")
		}
	}
	req.WriteString("\r\n")

	if _, err := io.WriteString(nc, req.String()); err != nil {
		_ = nc.Close()
		return nil, err
	}

	br := bufio.NewReader(nc)
	statusLine, err := br.ReadString('\n')
	if err != nil {
		_ = nc.Close()
		return nil, err
	}
	if !strings.Contains(statusLine, "101") {
		_ = nc.Close()
		return nil, fmt.Errorf("websocket handshake rejected: %s", strings.TrimSpace(statusLine))
	}
	expectedAccept := computeAcceptKey(secKey)
	gotAccept := ""
	for {
		line, err := br.ReadString('\n')
		if err != nil {
			_ = nc.Close()
			return nil, err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			break
		}
		if k, v, ok := strings.Cut(line, ":"); ok && strings.EqualFold(strings.TrimSpace(k), "Sec-WebSocket-Accept") {
			gotAccept = strings.TrimSpace(v)
		}
	}
	if gotAccept != expectedAccept {
		_ = nc.Close()
		return nil, errors.New("invalid Sec-WebSocket-Accept")
	}

	return &Conn{
		netConn:  nc,
		br:       br,
		bw:       bufio.NewWriter(nc),
		isClient: true,
	}, nil
}

// ReadMessage reads the next complete text/binary WebSocket message, handling control frames (ping/pong/close).
func (c *Conn) ReadMessage() (opcode byte, payload []byte, err error) {
	var assembled []byte
	var msgOp byte

	for {
		fin, op, data, err := c.readFrame()
		if err != nil {
			return 0, nil, err
		}
		switch op {
		case OpPing:
			_ = c.WriteFrame(OpPong, data)
			continue
		case OpPong:
			continue
		case OpClose:
			_ = c.WriteFrame(OpClose, nil)
			return OpClose, data, io.EOF
		case OpText, OpBinary:
			msgOp = op
			assembled = append(assembled, data...)
		case OpContinuation:
			assembled = append(assembled, data...)
		default:
			return 0, nil, fmt.Errorf("unsupported websocket opcode %d", op)
		}
		if fin {
			return msgOp, assembled, nil
		}
	}
}

// WriteText sends a UTF-8 text WebSocket frame.
func (c *Conn) WriteText(data []byte) error {
	return c.WriteFrame(OpText, data)
}

// WritePing sends a Ping control frame.
func (c *Conn) WritePing() error {
	return c.WriteFrame(OpPing, []byte("ping"))
}

// WriteFrame writes a single WebSocket frame (masked if client, unmasked if server).
func (c *Conn) WriteFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.closed {
		return net.ErrClosed
	}

	var header [14]byte
	header[0] = 0x80 | (opcode & 0x0F)
	idx := 2
	n := len(payload)
	maskBit := byte(0)
	if c.isClient {
		maskBit = 0x80
	}

	switch {
	case n <= 125:
		header[1] = maskBit | byte(n)
	case n <= 65535:
		header[1] = maskBit | 126
		binary.BigEndian.PutUint16(header[2:4], uint16(n))
		idx = 4
	default:
		header[1] = maskBit | 127
		binary.BigEndian.PutUint64(header[2:10], uint64(n))
		idx = 10
	}

	var maskKey [4]byte
	if c.isClient {
		_, _ = rand.Read(maskKey[:])
		copy(header[idx:idx+4], maskKey[:])
		idx += 4
	}

	if _, err := c.bw.Write(header[:idx]); err != nil {
		return err
	}
	if n > 0 {
		if c.isClient {
			masked := make([]byte, n)
			for i := 0; i < n; i++ {
				masked[i] = payload[i] ^ maskKey[i%4]
			}
			if _, err := c.bw.Write(masked); err != nil {
				return err
			}
		} else {
			if _, err := c.bw.Write(payload); err != nil {
				return err
			}
		}
	}
	return c.bw.Flush()
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	return c.netConn.SetReadDeadline(t)
}

func (c *Conn) Close() error {
	c.writeMu.Lock()
	if c.closed {
		c.writeMu.Unlock()
		return nil
	}
	c.closed = true
	c.writeMu.Unlock()
	return c.netConn.Close()
}

func (c *Conn) readFrame() (fin bool, opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err := io.ReadFull(c.br, hdr[:]); err != nil {
		return false, 0, nil, err
	}
	fin = (hdr[0] & 0x80) != 0
	opcode = hdr[0] & 0x0F
	masked := (hdr[1] & 0x80) != 0
	length := uint64(hdr[1] & 0x7F)

	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.br, ext[:]); err != nil {
			return false, 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	if length > maxFramePayload {
		return false, 0, nil, errors.New("websocket frame exceeds max payload size")
	}

	var maskKey [4]byte
	if masked {
		if _, err := io.ReadFull(c.br, maskKey[:]); err != nil {
			return false, 0, nil, err
		}
	}
	payload = make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(c.br, payload); err != nil {
			return false, 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i%4]
			}
		}
	}
	return fin, opcode, payload, nil
}

func computeAcceptKey(key string) string {
	h := sha1.New()
	_, _ = h.Write([]byte(key + wsGUID))
	return base64.StdEncoding.EncodeToString(h.Sum(nil))
}

func headerContainsToken(headerVal, token string) bool {
	for _, part := range strings.Split(headerVal, ",") {
		if strings.EqualFold(strings.TrimSpace(part), token) {
			return true
		}
	}
	return false
}
