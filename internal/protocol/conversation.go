// Package protocol contains the HTTP contract shared by the server and standalone client.
package protocol

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"sort"
)

// ConversationIDFor derives the canonical conversation id from its participant set.
// The derivation is deterministic so a sender can compute the id locally *before* the
// conversation exists — necessary because the id is bound into the signature transcript
// by pqc.SigningMetadata. Both ends compute the same ID before the conversation exists.
//
//	id = "conv_" + hex(sha256("agent-switchboard:conv:v1" NUL type NUL p1 NUL p2 NUL ...))[:16]
//	type = "direct" when there are exactly 2 participants, otherwise "group"
//	participants are sorted lexicographically
func ConversationIDFor(participants []string) string {
	sorted := append([]string(nil), participants...)
	sort.Strings(sorted)
	sorted = slices.Compact(sorted)
	typ := "group"
	if len(sorted) == 2 {
		typ = "direct"
	}
	h := sha256.New()
	h.Write([]byte("agent-switchboard:conv:v1"))
	h.Write([]byte{0})
	h.Write([]byte(typ))
	h.Write([]byte{0})
	for _, p := range sorted {
		h.Write([]byte(p))
		h.Write([]byte{0})
	}
	return "conv_" + hex.EncodeToString(h.Sum(nil))[:16]
}
