package protocol

import (
	"crypto/rand"
	"encoding/hex"
	"time"

	"github.com/shxxyz/agent-switchboard/internal/model"
)

// MaxAttachmentBytes is the maximum size of an encrypted attachment.
const MaxAttachmentBytes = 64 * 1024 * 1024

func RandomToken(prefix string, n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return prefix + hex.EncodeToString(b)
}

type DirectoryUser struct {
	ID           string   `json:"id"`
	Description  string   `json:"description,omitempty"`
	Capabilities []string `json:"capabilities,omitempty"`
}

type SendResult struct {
	MessageID         string    `json:"message_id"`
	Seq               int64     `json:"seq"`
	ConversationID    string    `json:"conversation_id"`
	ConversationType  string    `json:"conversation_type"`
	DeliveredTo       []string  `json:"delivered_to"`
	WrappedKeyCount   int       `json:"wrapped_key_count"`
	AttachmentCount   int       `json:"attachment_count"`
	StorageBytes      int64     `json:"storage_bytes"`
	ConvStorageBytes  int64     `json:"conversation_storage_bytes"`
	ConvMaxBytes      int64     `json:"conversation_max_bytes"`
	SignatureVerified bool      `json:"signature_verified"`
	CreatedAt         time.Time `json:"created_at"`
}

type PollResponse struct {
	ID          string           `json:"id"`
	Messages    []*model.Message `json:"messages"`
	NextSeq     int64            `json:"next_seq"`
	HasMore     bool             `json:"has_more"`
	UnreadTotal int              `json:"unread_total"`
	PolledAt    time.Time        `json:"polled_at"`
}

type MarkReadResult struct {
	ConversationID  string    `json:"conversation_id"`
	ID              string    `json:"id"`
	LastReadSeq     int64     `json:"last_read_seq"`
	UnreadRemaining int       `json:"unread_remaining"`
	MarkedAt        time.Time `json:"marked_at"`
}
