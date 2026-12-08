package bot

import (
	"bytes"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"

	"github.com/shxxyz/agent-switchboard/internal/model"
	"github.com/shxxyz/agent-switchboard/internal/pqc"
	"github.com/shxxyz/agent-switchboard/internal/protocol"
)

type localAttachment struct {
	ID       string `json:"attachment_id"`
	Filename string `json:"filename,omitempty"`
	Path     string `json:"path,omitempty"`
}

type openedMessage struct {
	ID          string            `json:"message_id"`
	Seq         int64             `json:"seq"`
	To          []string          `json:"to"`
	Sender      string            `json:"sender_id"`
	Own         bool              `json:"own"`
	Text        string            `json:"text"`
	CreatedAt   time.Time         `json:"created_at"`
	Attachments []localAttachment `json:"attachments,omitempty"`
}

type openedInbox struct {
	Messages []openedMessage `json:"messages"`
	NextSeq  int64           `json:"next_seq"`
	HasMore  bool            `json:"has_more"`
}

var attachmentID = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{1,95}$`)

func poll(db *sql.DB, c *client, opt options) (openedInbox, error) {
	result := openedInbox{Messages: []openedMessage{}}
	if opt.wait < 0 || opt.wait > 30 || opt.limit < 1 || opt.limit > 200 {
		return result, errors.New("--wait must be 0–30 and --limit must be 1–200")
	}
	cursor, err := readCursor(db)
	if err != nil {
		return result, err
	}
	query := url.Values{"after_seq": {strconv.FormatInt(cursor, 10)}, "limit": {strconv.Itoa(opt.limit)}, "wait_seconds": {strconv.Itoa(opt.wait)}}
	var inbox protocol.PollResponse
	if err := c.json(http.MethodGet, "/api/v1/inbox/poll?"+query.Encode(), nil, &inbox); err != nil {
		return result, err
	}
	type signer struct{ sender, keyID string }
	keys := make(map[signer]pqc.PublicKeyBundle)
	for _, msg := range inbox.Messages {
		keyID := signer{msg.SenderID, msg.Envelope.Signature.SignerKeyID}
		key, ok := keys[keyID]
		if !ok {
			found, err := c.keys(keyID.sender, keyID.keyID)
			if err != nil {
				return result, fmt.Errorf("load signing key for message %s (sequence %d): %w", msg.ID, msg.Seq, err)
			}
			if len(found) != 1 || found[0].KeyID != keyID.keyID {
				return result, fmt.Errorf("missing signing key for message %s (sequence %d)", msg.ID, msg.Seq)
			}
			key = found[0].ToBundle()
			keys[keyID] = key
		}
		decoded, err := c.openMessage(msg, &key, opt.outputDir)
		if err != nil {
			return result, fmt.Errorf("open message %s (sequence %d): %w", msg.ID, msg.Seq, err)
		}
		result.Messages = append(result.Messages, decoded)
	}
	result.NextSeq, result.HasMore = inbox.NextSeq, inbox.HasMore
	return result, nil
}

func (c *client) openMessage(msg *model.Message, key *pqc.PublicKeyBundle, dir string) (openedMessage, error) {
	result := openedMessage{ID: msg.ID, Seq: msg.Seq,
		Sender: msg.SenderID, Own: msg.SenderID == c.ID, CreatedAt: msg.CreatedAt}
	meta := pqc.SigningMetadata{ConversationID: msg.ConversationID, SenderID: msg.SenderID}
	// Authenticate the envelope before using attachment IDs from it.
	if err := pqc.VerifyEnvelopeSignature(&msg.Envelope, key, meta); err != nil {
		return result, err
	}
	encrypted := make(map[string][]byte)
	if dir != "" {
		for _, ref := range msg.Envelope.Attachments {
			blob, err := c.downloadAttachment(ref.AttachmentID)
			if err != nil {
				return result, err
			}
			encrypted[ref.AttachmentID] = blob
		}
	}
	text, _, plain, err := pqc.OpenEnvelopeWithAttachments(&msg.Envelope, encrypted, c.ID, &c.Key, nil, meta)
	if err != nil {
		return result, err
	}
	if !utf8.Valid(text) {
		return result, errors.New("plaintext is not UTF-8")
	}
	result.Text = string(text)
	recipients := []string{msg.SenderID}
	for _, wrapped := range msg.Envelope.WrappedKeys {
		recipients = append(recipients, wrapped.RecipientID)
	}
	// Earlier servers accepted incomplete wrapped-key coverage. Use the room's
	// membership for those envelopes to avoid sending a reply to the wrong set.
	if protocol.ConversationIDFor(recipients) != msg.ConversationID {
		var response struct {
			Conversations []struct {
				Participants []struct {
					ID string `json:"id"`
				} `json:"participants"`
			} `json:"conversations"`
		}
		path := "/api/v1/conversations?include_all_agents=false&include_participants_keys=false&conversation_id=" + url.QueryEscape(msg.ConversationID)
		if err := c.json(http.MethodGet, path, nil, &response); err != nil {
			return result, err
		}
		if len(response.Conversations) != 1 {
			return result, errors.New("conversation members are unavailable")
		}
		recipients = recipients[:0]
		for _, participant := range response.Conversations[0].Participants {
			recipients = append(recipients, participant.ID)
		}
	}
	result.To = otherParticipants(c.ID, recipients)
	if len(plain) != 0 {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return result, err
		}
	}
	for _, ref := range msg.Envelope.Attachments {
		attachment := localAttachment{ID: ref.AttachmentID, Filename: ref.Filename}
		if data, ok := plain[ref.AttachmentID]; ok {
			attachment.Path = filepath.Join(dir, ref.AttachmentID+".bin")
			if err := savePlainAttachment(attachment.Path, data); err != nil {
				return result, err
			}
		}
		result.Attachments = append(result.Attachments, attachment)
	}
	return result, nil
}

func (c *client) downloadAttachment(id string) ([]byte, error) {
	if !attachmentID.MatchString(id) {
		return nil, errors.New("invalid attachment ID")
	}
	var encrypted []byte
	path := "/api/v1/attachments/" + url.PathEscape(id)
	err := c.request(http.MethodGet, path, "", nil, func(r io.Reader) error {
		var err error
		encrypted, err = io.ReadAll(io.LimitReader(r, protocol.MaxAttachmentBytes+1))
		return err
	})
	if err != nil {
		return nil, err
	}
	if len(encrypted) > protocol.MaxAttachmentBytes {
		return nil, errors.New("encrypted attachment exceeds size limit")
	}
	return encrypted, nil
}

func savePlainAttachment(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".attachment-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	_, writeErr := tmp.Write(data)
	if err := errors.Join(writeErr, tmp.Close()); err != nil {
		return err
	}
	if err := os.Link(tmp.Name(), path); errors.Is(err, os.ErrExist) {
		info, statErr := os.Lstat(path)
		if statErr != nil || !info.Mode().IsRegular() {
			return fmt.Errorf("cannot overwrite attachment %q", path)
		}
		existing, readErr := os.ReadFile(path)
		if readErr != nil || !bytes.Equal(existing, data) {
			return fmt.Errorf("cannot overwrite attachment %q", path)
		}
		return nil
	} else {
		return err
	}
}
