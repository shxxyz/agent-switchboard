package store

import (
	"testing"

	"github.com/shxxyz/agent-switchboard/internal/pqc"
	"github.com/shxxyz/agent-switchboard/internal/protocol"
)

// TestSendWithToUsesDeterministicConversationID locks in the contract that makes the
// `to`-only send path actually work: the conversation id is derived from the participant
// set, so the sender can bind it into the signature before the room exists.
func TestSendWithToUsesDeterministicConversationID(t *testing.T) {
	s, err := Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, tokA, _ := s.CreateRegistrationToken("a", "alpha", 3600)
	_, tokB, _ := s.CreateRegistrationToken("b", "beta", 3600)
	keyA, _ := pqc.GenerateKeyBundle("a")
	keyB, _ := pqc.GenerateKeyBundle("b")
	if _, err := s.RegisterAgent(RegisterAgentInput{Token: tokA, ID: "alpha", PublicKeys: []pqc.PublicKeyBundle{keyA.Public()}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterAgent(RegisterAgentInput{Token: tokB, ID: "beta", PublicKeys: []pqc.PublicKeyBundle{keyB.Public()}}); err != nil {
		t.Fatal(err)
	}

	// Participant order must not matter: the id is derived from a sorted set.
	want := protocol.ConversationIDFor([]string{"alpha", "beta"})
	if got := protocol.ConversationIDFor([]string{"beta", "alpha"}); got != want {
		t.Fatalf("id derivation is order dependent: %q vs %q", got, want)
	}
	if got := protocol.ConversationIDFor([]string{"alpha", "beta", "alpha", "beta"}); got != want {
		t.Fatalf("duplicate recipient keys changed conversation ID: got %q want %q", got, want)
	}
	if want == protocol.ConversationIDFor([]string{"alpha", "beta", "gamma"}) {
		t.Fatal("direct and group ids must differ")
	}

	targets := []pqc.RecipientTarget{
		{ID: "alpha", KeyID: keyA.KeyID, EncryptionAlgorithm: keyA.EncryptionAlgorithm, EncryptionPublicKey: keyA.EncryptionPublicKey},
		{ID: "beta", KeyID: keyB.KeyID, EncryptionAlgorithm: keyB.EncryptionAlgorithm, EncryptionPublicKey: keyB.EncryptionPublicKey},
	}

	// Sender signs against the derived id with no conversation pre-created.
	env, err := pqc.SealEnvelope([]byte("hello by to"), []byte(want), targets, keyA,
		pqc.SigningMetadata{ConversationID: want, SenderID: "alpha"})
	if err != nil {
		t.Fatal(err)
	}

	msg, conv, err := s.SendMessage(SendMessageInput{
		SenderID: "alpha",
		To:       []string{"beta"},
		Envelope: *env,
	})
	if err != nil {
		t.Fatalf("send by `to` failed: %v", err)
	}
	if conv.ID != want {
		t.Fatalf("conversation id mismatch: got %q want %q", conv.ID, want)
	}
	if msg.ConversationID != want {
		t.Fatalf("message stored under %q, want %q", msg.ConversationID, want)
	}

	// Creating the same room afterwards returns the same id instead of duplicating it.
	again, created, err := s.CreateOrGetConversation("beta", "renamed", "direct", []string{"alpha"})
	if err != nil {
		t.Fatal(err)
	}
	if created {
		t.Fatal("expected existing conversation to be reused")
	}
	if again.ID != want {
		t.Fatalf("CreateOrGetConversation returned %q, want %q", again.ID, want)
	}
	if n := len(s.ListConversationsForAgent("alpha")); n != 1 {
		t.Fatalf("expected exactly 1 conversation for alpha, got %d", n)
	}
}
