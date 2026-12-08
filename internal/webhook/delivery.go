// Package webhook delivers switchboard event notifications over HTTP.
package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/events"
	"github.com/shxxyz/agent-switchboard/internal/model"
)

type Config struct {
	URL           string    `json:"url"`
	Enabled       bool      `json:"enabled"`
	Secret        string    `json:"secret,omitempty"`
	Authorization string    `json:"authorization,omitempty"`
	UpdatedAt     time.Time `json:"updated_at"`
}

var errPrivateDestination = errors.New("webhook destination must use a public address")

func ValidateURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return errors.New("enter an HTTPS URL without credentials or a fragment")
	}
	if ip, err := netip.ParseAddr(u.Hostname()); err == nil && !publicIP(ip) {
		return errPrivateDestination
	}
	if u.Port() != "" {
		port, err := strconv.Atoi(u.Port())
		if err != nil || port < 1 || port > 65535 {
			return errors.New("invalid webhook port")
		}
	}
	return nil
}

var blockedNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"), netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("192.0.0.0/24"), netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"), netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"), netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"), netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
}

var globalIPv6 = netip.MustParsePrefix("2000::/3")

func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || (ip.Is6() && !globalIPv6.Contains(ip)) {
		return false
	}
	for _, block := range blockedNetworks {
		if block.Contains(ip) {
			return false
		}
	}
	return true
}

func dialPublic(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return nil, err
	}
	// Reject mixed answers and dial the checked address directly.
	for _, ip := range ips {
		if !publicIP(ip) {
			return nil, errPrivateDestination
		}
	}
	dialer := net.Dialer{Timeout: 3 * time.Second}
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	return nil, errors.New("could not connect to webhook destination")
}

type Result struct {
	At          time.Time  `json:"at"`
	Event       string     `json:"event"`
	Status      int        `json:"status,omitempty"`
	Error       string     `json:"error,omitempty"`
	Attempts    int        `json:"attempts,omitempty"`
	NextAttempt *time.Time `json:"next_attempt,omitempty"`
}

type Notification struct {
	events.Event
	DeliveryID string `json:"delivery_id"`
}

func NewNotification(id string, event events.Event) Notification {
	if msg, ok := event.Payload.(*model.Message); ok && msg != nil {
		event.Payload = map[string]string{"message_id": msg.ID}
	} else {
		event.Payload = nil
	}
	return Notification{Event: event, DeliveryID: id}
}

type Delivery struct {
	Notification
	Attempts int
}

type Queue interface {
	NextWebhook(time.Time) (Delivery, Config, error)
	CompleteWebhook(Delivery, Result) error
}

type Dispatcher struct{ client *http.Client }

func New() *Dispatcher {
	transport := &http.Transport{DialContext: dialPublic, IdleConnTimeout: 30 * time.Second, MaxIdleConns: 2}
	return &Dispatcher{client: &http.Client{
		Transport: transport, Timeout: 5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

// Start returns a channel closed after the worker stops using the queue.
func (d *Dispatcher) Start(ctx context.Context, q Queue) <-chan struct{} {
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer d.client.CloseIdleConnections()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for ctx.Err() == nil {
			job, cfg, err := q.NextWebhook(time.Now().UTC())
			if err != nil {
				log.Printf("read webhook queue: %v", err)
			} else if job.DeliveryID != "" {
				result := d.deliver(ctx, cfg, job.Notification)
				if ctx.Err() != nil {
					return
				}
				result.Attempts = job.Attempts + 1
				if result.Attempts < 8 && retryable(result) {
					next := time.Now().UTC().Add(5 * time.Second << job.Attempts)
					result.NextAttempt = &next
				}
				if err := q.CompleteWebhook(job, result); err == nil {
					continue
				} else {
					log.Printf("update webhook queue: %v", err)
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
			}
		}
	}()
	return done
}

func retryable(result Result) bool {
	return result.Error != "" && (result.Status == 0 || result.Status == 408 || result.Status == 429 || result.Status >= 500)
}

func (d *Dispatcher) Test(ctx context.Context, cfg Config, id string) Result {
	return d.deliver(ctx, cfg, NewNotification(id, events.Event{Type: "webhook.test", Timestamp: time.Now().UTC()}))
}

func (d *Dispatcher) deliver(ctx context.Context, cfg Config, n Notification) Result {
	result := Result{At: time.Now().UTC(), Event: n.Type}
	result.Status, result.Error = d.post(ctx, cfg, n, result.At)
	return result
}

func (d *Dispatcher) post(ctx context.Context, cfg Config, event Notification, at time.Time) (int, string) {
	if err := ValidateURL(cfg.URL); err != nil {
		return 0, err.Error()
	}
	body, err := json.Marshal(event)
	if err != nil {
		return 0, "could not encode event"
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.URL, bytes.NewReader(body))
	if err != nil {
		return 0, "invalid webhook request"
	}
	timestamp := strconv.FormatInt(at.Unix(), 10)
	mac := hmac.New(sha256.New, []byte(cfg.Secret))
	mac.Write([]byte(timestamp + "."))
	mac.Write(body)
	req.Header.Set("Content-Type", "application/json")
	if cfg.Authorization != "" {
		req.Header.Set("Authorization", cfg.Authorization)
	}
	req.Header.Set("X-Switchboard-Delivery-ID", event.DeliveryID)
	req.Header.Set("X-Switchboard-Timestamp", timestamp)
	req.Header.Set("X-Switchboard-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
	resp, err := d.client.Do(req)
	if err != nil {
		// The URL can contain a credential in its path or query. Don't expose transport errors verbatim.
		if errors.Is(err, errPrivateDestination) {
			return 0, errPrivateDestination.Error()
		}
		return 0, "webhook connection failed or timed out"
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp.StatusCode, fmt.Sprintf("receiver returned HTTP %d", resp.StatusCode)
	}
	return resp.StatusCode, ""
}
