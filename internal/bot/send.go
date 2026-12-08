package bot

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/shxxyz/agent-switchboard/internal/pqc"
	"github.com/shxxyz/agent-switchboard/internal/protocol"
)

const maxText = 1 << 20

type outgoing struct {
	To        []string     `json:"to,omitempty"`
	RequestID string       `json:"client_message_id"`
	Envelope  pqc.Envelope `json:"envelope"`
}

type destination struct {
	ID string   `json:"id"`
	To []string `json:"to"`
}

type sealedRequest struct {
	destination
	payload     []byte
	attachments []byte
}

func otherParticipants(self string, ids []string) []string {
	others := make([]string, 0, len(ids))
	for _, id := range ids {
		if id != self {
			others = append(others, id)
		}
	}
	slices.Sort(others)
	return slices.Compact(others)
}

func recipientGroups(raw, self string) ([][]string, error) {
	var groups [][]string
	seen := make(map[string]bool)
	for _, group := range strings.Split(raw, "|") {
		ids := strings.Split(group, ",")
		for i, id := range ids {
			ids[i] = strings.TrimSpace(id)
			if !botID.MatchString(ids[i]) {
				return nil, fmt.Errorf("invalid recipient ID %q", ids[i])
			}
		}
		to := otherParticipants(self, ids)
		if len(to) == 0 {
			return nil, errors.New("each conversation needs at least one other account")
		}
		key := strings.Join(to, ",")
		if !seen[key] {
			groups = append(groups, to)
			seen[key] = true
		}
	}
	return groups, nil
}

func send(db *sql.DB, c *client, opt options, stdin io.Reader) (any, error) {
	groups, err := recipientGroups(opt.to, c.ID)
	if err != nil {
		return nil, err
	}
	id := opt.requestID
	if len(id) > 128 || strings.ContainsAny(id, "\x00\r\n") {
		return nil, errors.New("request ID must be at most 128 bytes and contain no line break")
	}
	text := []byte(opt.message)
	if opt.message == "" {
		text, err = io.ReadAll(io.LimitReader(stdin, maxText+1))
		if err != nil {
			return nil, err
		}
	}
	if len(text) > maxText || !utf8.Valid(text) || (len(text) == 0 && opt.attach == "") {
		return nil, errors.New("supply UTF-8 text up to 1 MiB or an attachment")
	}
	var files []pqc.PlainAttachment
	if opt.attach != "" {
		attachment, err := readAttachment(opt.attach)
		if err != nil {
			return nil, err
		}
		files = []pqc.PlainAttachment{attachment}
	}
	staged := make([]sealedRequest, 0, len(groups))
	targets := make(map[string][]pqc.RecipientTarget)
	for _, to := range groups {
		dest := destination{ID: id, To: to}
		if len(groups) > 1 {
			dest.ID = protocol.RandomToken("bot_part_", 16)
		}
		request, err := c.seal(dest, text, files, targets)
		if err != nil {
			return nil, fmt.Errorf("prepare send to %s: %w", strings.Join(to, ","), err)
		}
		staged = append(staged, request)
	}
	if err := queueSend(db, id, staged); err != nil {
		return nil, err
	}
	return deliverSend(db, c, id, func(dest destination) error {
		// Refresh just this conversation, including any keys cached during initial sealing.
		request, err := c.seal(dest, text, files, make(map[string][]pqc.RecipientTarget))
		if err != nil {
			return err
		}
		_, err = db.Exec("UPDATE outgoing SET payload=?,attachments=? WHERE id=? AND result IS NULL",
			request.payload, request.attachments, dest.ID)
		return err
	})
}

func queueSend(db *sql.DB, id string, requests []sealedRequest) error {
	tx, err := db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists bool
	if err := tx.QueryRow(`SELECT EXISTS(SELECT 1 FROM outgoing WHERE id=? UNION ALL SELECT 1 FROM outgoing_batches WHERE id=?)`, id, id).Scan(&exists); err != nil {
		return err
	}
	if exists {
		return fmt.Errorf("request ID %q already exists; use retry --request-id %q", id, id)
	}
	destinations := make([]destination, 0, len(requests))
	for _, r := range requests {
		if _, err := tx.Exec("INSERT INTO outgoing(id,payload,attachments) VALUES(?,?,?)", r.ID, r.payload, r.attachments); err != nil {
			return err
		}
		destinations = append(destinations, r.destination)
	}
	raw, err := json.Marshal(destinations)
	if err != nil {
		return err
	}
	if _, err := tx.Exec("INSERT INTO outgoing_batches(id,destinations) VALUES(?,?)", id, raw); err != nil {
		return err
	}
	return tx.Commit()
}

type deliveryReceipt struct {
	To        []string `json:"to"`
	MessageID string   `json:"message_id,omitempty"`
	Seq       int64    `json:"seq,omitempty"`
	Error     string   `json:"error,omitempty"`
}

type sendReceipt struct {
	RequestID string `json:"request_id"`
	deliveryReceipt
}

type batchReceipt struct {
	RequestID  string            `json:"request_id"`
	Deliveries []deliveryReceipt `json:"deliveries"`
}

func deliverSend(db *sql.DB, c *client, id string, refresh func(destination) error) (any, error) {
	if id == "" {
		return nil, errors.New("--request-id is required")
	}
	var raw []byte
	err := db.QueryRow("SELECT destinations FROM outgoing_batches WHERE id=?", id).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		// Profiles created before grouped sends only have the underlying request row.
		sent, err := retryOne(db, c, id)
		if err != nil {
			return nil, err
		}
		return sendReceipt{RequestID: id, deliveryReceipt: deliveryReceipt{To: sent.DeliveredTo, MessageID: sent.MessageID, Seq: sent.Seq}}, nil
	}
	if err != nil {
		return nil, err
	}
	var destinations []destination
	if err := json.Unmarshal(raw, &destinations); err != nil {
		return nil, err
	}
	batch := batchReceipt{RequestID: id, Deliveries: make([]deliveryReceipt, 0, len(destinations))}
	var failure bool
	for _, dest := range destinations {
		sent, err := retryOne(db, c, dest.ID)
		var status *apiError
		if refresh != nil && errors.As(err, &status) && status.Code == "recipient_keys_changed" {
			if err = refresh(dest); err == nil {
				sent, err = retryOne(db, c, dest.ID)
			}
		}
		receipt := deliveryReceipt{To: dest.To, MessageID: sent.MessageID, Seq: sent.Seq}
		if err != nil {
			receipt.Error = err.Error()
			failure = true
		}
		batch.Deliveries = append(batch.Deliveries, receipt)
	}
	if failure {
		err = fmt.Errorf("request %q has undelivered conversations; use retry --request-id %q", id, id)
	}
	if len(batch.Deliveries) == 1 {
		return sendReceipt{RequestID: id, deliveryReceipt: batch.Deliveries[0]}, err
	}
	return batch, err
}

func readAttachment(path string) (pqc.PlainAttachment, error) {
	var attachment pqc.PlainAttachment
	f, err := os.Open(path)
	if err != nil {
		return attachment, err
	}
	defer f.Close()
	// AES-GCM adds a 16-byte authentication tag.
	data, err := io.ReadAll(io.LimitReader(f, protocol.MaxAttachmentBytes-15))
	if err != nil {
		return attachment, err
	}
	if len(data) > protocol.MaxAttachmentBytes-16 {
		return attachment, errors.New("attachment exceeds the encrypted attachment size limit")
	}
	contentType := mime.TypeByExtension(filepath.Ext(path))
	if contentType == "" {
		contentType = http.DetectContentType(data)
	}
	return pqc.PlainAttachment{Filename: filepath.Base(path), ContentType: contentType, Data: data}, nil
}

func (c *client) seal(dest destination, text []byte, files []pqc.PlainAttachment, cache map[string][]pqc.RecipientTarget) (sealedRequest, error) {
	request := sealedRequest{destination: dest}
	ids := append([]string{c.ID}, dest.To...)
	convID := protocol.ConversationIDFor(ids)
	var targets []pqc.RecipientTarget
	for _, id := range ids {
		if cache[id] == nil {
			keys, err := c.keys(id, "")
			if err != nil {
				return request, err
			}
			if len(keys) == 0 {
				return request, fmt.Errorf("participant %q has no active keys", id)
			}
			for _, key := range keys {
				cache[id] = append(cache[id], pqc.RecipientTarget{ID: id, KeyID: key.KeyID,
					EncryptionAlgorithm: key.EncryptionAlgorithm, EncryptionPublicKey: key.EncryptionPublicKey})
			}
		}
		targets = append(targets, cache[id]...)
	}
	meta := pqc.SigningMetadata{ConversationID: convID, SenderID: c.ID}
	envelope, blobs, err := pqc.SealEnvelopeWithAttachments(text, []byte(convID), files, targets, &c.Key, meta)
	if err != nil {
		return request, err
	}
	request.payload, err = json.Marshal(outgoing{To: dest.To, RequestID: dest.ID, Envelope: *envelope})
	if err != nil {
		return request, err
	}
	request.attachments, err = json.Marshal(blobs)
	return request, err
}

func retryOne(db *sql.DB, c *client, id string) (protocol.SendResult, error) {
	var result protocol.SendResult
	if id == "" {
		return result, errors.New("--request-id is required")
	}
	var payload, blobs, previous []byte
	if err := db.QueryRow("SELECT payload,attachments,result FROM outgoing WHERE id=?", id).Scan(&payload, &blobs, &previous); err != nil {
		return result, fmt.Errorf("load outgoing request %q: %w", id, err)
	}
	if previous != nil {
		err := json.Unmarshal(previous, &result)
		return result, err
	}
	var attachments map[string][]byte
	if err := json.Unmarshal(blobs, &attachments); err != nil {
		return result, err
	}
	if err := c.postOutgoing(payload, attachments, &result); err != nil {
		return result, fmt.Errorf("request %q remains in the local outbox: %w", id, err)
	}
	receipt, err := json.Marshal(&result)
	if err != nil {
		return result, err
	}
	if _, err := db.Exec("UPDATE outgoing SET payload=NULL,attachments=NULL,result=? WHERE id=?", receipt, id); err != nil {
		return result, fmt.Errorf("record send receipt for request %q: %w", id, err)
	}
	return result, nil
}

func (c *client) postOutgoing(payload []byte, attachments map[string][]byte, result *protocol.SendResult) error {
	if len(attachments) == 0 {
		return c.json(http.MethodPost, "/api/v1/inbox/send", json.RawMessage(payload), result)
	}
	var body bytes.Buffer
	form := multipart.NewWriter(&body)
	if err := form.WriteField("payload", string(payload)); err != nil {
		return err
	}
	for id, blob := range attachments {
		part, err := form.CreateFormFile(id, id+".bin")
		if err != nil {
			return err
		}
		if _, err := part.Write(blob); err != nil {
			return err
		}
	}
	if err := form.Close(); err != nil {
		return err
	}
	return c.request(http.MethodPost, "/api/v1/inbox/send", form.FormDataContentType(), &body, func(r io.Reader) error {
		return json.NewDecoder(r).Decode(result)
	})
}
