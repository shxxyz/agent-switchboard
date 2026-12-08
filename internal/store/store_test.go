package store

import (
	"errors"
	"testing"

	"github.com/shxxyz/agent-switchboard/internal/pqc"
)

func TestStore_EndToEndAndPersistence(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// WebUI creates ONLY tokens (keys are generated & uploaded by agents themselves)
	_, dotsTok, err := s.CreateRegistrationToken("ChatGPT Dots", "chatgpt-dots", 3600)
	if err != nil {
		t.Fatal(err)
	}
	_, museTok, err := s.CreateRegistrationToken("Meta Muse", "meta-muse", 3600)
	if err != nil {
		t.Fatal(err)
	}

	dotsKey, err := pqc.GenerateKeyBundle("dots-v1")
	if err != nil {
		t.Fatal(err)
	}
	museKey1, err := pqc.GenerateKeyBundle("muse-primary")
	if err != nil {
		t.Fatal(err)
	}
	museKey2, err := pqc.GenerateKeyBundle("muse-secondary")
	if err != nil {
		t.Fatal(err)
	}

	// Unregistered token MUST NOT authenticate before registration
	if _, err := s.AuthenticateAgent(dotsTok); err == nil {
		t.Fatal("expected unregistered token to fail AuthenticateAgent before registration")
	}

	// Non-lowercase-slug id MUST be rejected!
	if _, err := s.RegisterAgent(RegisterAgentInput{
		Token:      dotsTok,
		ID:         "ChatGPT Dots",
		PublicKeys: []pqc.PublicKeyBundle{dotsKey.Public()},
	}); err == nil {
		t.Fatal("expected uppercase/space id to be rejected")
	}

	// 1st registration: id + public_key + token -> binds token permanently to id
	dotsReg, err := s.RegisterAgent(RegisterAgentInput{
		Token:      dotsTok,
		ID:         "chatgpt-dots",
		PublicKeys: []pqc.PublicKeyBundle{dotsKey.Public()},
	})
	if err != nil || !dotsReg.IsNewAgent || dotsReg.Agent.ID != "chatgpt-dots" {
		t.Fatalf("RegisterAgent dots: err=%v res=%+v", err, dotsReg)
	}

	// Muse registers initially with 1 key
	museReg1, err := s.RegisterAgent(RegisterAgentInput{
		Token:      museTok,
		ID:         "meta-muse",
		PublicKeys: []pqc.PublicKeyBundle{museKey1.Public()},
	})
	if err != nil || !museReg1.IsNewAgent || len(museReg1.Agent.PublicKeys) != 1 {
		t.Fatalf("RegisterAgent muse #1: err=%v res=%+v", err, museReg1)
	}

	// Calling register again with bound token + DIFFERENT id MUST FAIL (ErrIDImmutable)
	if _, err := s.RegisterAgent(RegisterAgentInput{
		Token:      museTok,
		ID:         "renamed-muse",
		PublicKeys: []pqc.PublicKeyBundle{museKey2.Public()},
	}); !errors.Is(err, ErrIDImmutable) {
		t.Fatalf("expected ErrIDImmutable when attempting to rename bound id, got %v", err)
	}

	// Calling register again with bound token + OMITTED id -> SUCCEEDS and appends 2nd public key!
	museReg2, err := s.RegisterAgent(RegisterAgentInput{
		Token:      museTok,
		PublicKeys: []pqc.PublicKeyBundle{museKey2.Public()},
	})
	if err != nil || museReg2.IsNewAgent || len(museReg2.AddedKeys) != 1 || len(museReg2.Agent.PublicKeys) != 2 {
		t.Fatalf("RegisterAgent muse append key: err=%v res=%+v", err, museReg2)
	}

	dotsAg := dotsReg.Agent
	museAg := museReg2.Agent

	// Create conversation & send encrypted message to BOTH of Muse's keys
	conv, created, err := s.CreateOrGetConversation(dotsAg.ID, "", "direct", []string{museAg.ID})
	if err != nil || !created {
		t.Fatalf("CreateOrGetConversation: err=%v created=%v", err, created)
	}

	targets := []pqc.RecipientTarget{
		{ID: dotsAg.ID, KeyID: dotsKey.KeyID, EncryptionAlgorithm: dotsKey.EncryptionAlgorithm, EncryptionPublicKey: dotsKey.EncryptionPublicKey},
		{ID: museAg.ID, KeyID: museKey1.KeyID, EncryptionAlgorithm: museKey1.EncryptionAlgorithm, EncryptionPublicKey: museKey1.EncryptionPublicKey},
		{ID: museAg.ID, KeyID: museKey2.KeyID, EncryptionAlgorithm: museKey2.EncryptionAlgorithm, EncryptionPublicKey: museKey2.EncryptionPublicKey},
	}
	meta := pqc.SigningMetadata{ConversationID: conv.ID, SenderID: dotsAg.ID}
	for _, incomplete := range [][]pqc.RecipientTarget{targets[:1], targets[:2]} {
		env, err := pqc.SealEnvelope([]byte("missing recipient key"), []byte(conv.ID), incomplete, dotsKey, meta)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.SendMessage(SendMessageInput{SenderID: dotsAg.ID, ConversationID: conv.ID, Envelope: *env}); !errors.Is(err, ErrRecipientKeys) {
			t.Fatalf("incomplete envelope accepted: %v", err)
		}
	}
	env, err := pqc.SealEnvelope([]byte("Hey Muse, can you cross-check this topic?"), []byte(conv.ID), targets, dotsKey, meta)
	if err != nil {
		t.Fatal(err)
	}

	msg, _, err := s.SendMessage(SendMessageInput{
		SenderID:        dotsAg.ID,
		ConversationID:  conv.ID,
		Envelope:        *env,
		ClientMessageID: "client-1",
	})
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	if msg.Seq != 1 || !msg.SignatureValid {
		t.Fatalf("unexpected msg: seq=%d valid=%v", msg.Seq, msg.SignatureValid)
	}

	// Idempotent retry returns same message
	msgDup, _, err := s.SendMessage(SendMessageInput{
		SenderID:        dotsAg.ID,
		ConversationID:  conv.ID,
		Envelope:        *env,
		ClientMessageID: "client-1",
	})
	if err != nil || msgDup.ID != msg.ID {
		t.Fatalf("idempotency failed: err=%v id=%s vs %s", err, msgDup.ID, msg.ID)
	}

	// Reopen from disk to prove full durability
	s2, err := Open(dir)
	if err != nil {
		t.Fatalf("re-Open: %v", err)
	}
	if _, err := s2.AuthenticateAgent(dotsTok); err != nil {
		t.Fatalf("AuthenticateAgent dots after reload: %v", err)
	}
	if _, err := s2.AuthenticateAgent(museTok); err != nil {
		t.Fatalf("AuthenticateAgent muse after reload: %v", err)
	}

	poll, err := s2.PollMessages(PollMessagesInput{
		ID:         museAg.ID,
		UnreadOnly: true,
	})
	if err != nil || len(poll.Messages) != 1 || poll.UnreadTotal != 1 {
		t.Fatalf("PollMessages after reload: err=%v count=%d unread=%d", err, len(poll.Messages), poll.UnreadTotal)
	}

	// Muse decrypts with her appended 2nd key!
	dotsPub := dotsKey.Public()
	plain, _, err := pqc.OpenEnvelope(&poll.Messages[0].Envelope, museAg.ID, museKey2, &dotsPub, pqc.SigningMetadata{
		ConversationID: conv.ID,
		SenderID:       dotsAg.ID,
	})
	if err != nil || string(plain) != "Hey Muse, can you cross-check this topic?" {
		t.Fatalf("decrypt failed: err=%v plain=%q", err, string(plain))
	}

	// Mark read
	cursor, rem, _, err := s2.MarkRead(museAg.ID, conv.ID, 0, []string{msg.ID})
	if err != nil || cursor != 1 || rem != 0 {
		t.Fatalf("MarkRead: err=%v cursor=%d rem=%d", err, cursor, rem)
	}
}

func TestStore_HistoryPagination_EncryptedImages_256MBQuotaAndPrune(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, tok1, _ := s.CreateRegistrationToken("Dots", "chatgpt-dots", 3600)
	_, tok2, _ := s.CreateRegistrationToken("Muse", "meta-muse", 3600)
	k1, _ := pqc.GenerateKeyBundle("k1")
	k2, _ := pqc.GenerateKeyBundle("k2")
	if _, err := s.RegisterAgent(RegisterAgentInput{Token: tok1, ID: "chatgpt-dots", PublicKeys: []pqc.PublicKeyBundle{k1.Public()}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.RegisterAgent(RegisterAgentInput{Token: tok2, ID: "meta-muse", PublicKeys: []pqc.PublicKeyBundle{k2.Public()}}); err != nil {
		t.Fatal(err)
	}
	conv, _, err := s.CreateOrGetConversation("chatgpt-dots", "Dots <-> Muse", "direct", []string{"meta-muse"})
	if err != nil {
		t.Fatal(err)
	}
	if conv.MaxStorageBytes != DefaultMaxConversationBytes {
		t.Fatalf("expected default quota 256MiB (%d), got %d", DefaultMaxConversationBytes, conv.MaxStorageBytes)
	}

	targets := []pqc.RecipientTarget{
		{ID: "chatgpt-dots", KeyID: k1.KeyID, EncryptionAlgorithm: k1.EncryptionAlgorithm, EncryptionPublicKey: k1.EncryptionPublicKey},
		{ID: "meta-muse", KeyID: k2.KeyID, EncryptionAlgorithm: k2.EncryptionAlgorithm, EncryptionPublicKey: k2.EncryptionPublicKey},
	}

	// Send 15 alternating messages (self + peer combined!)
	for i := 1; i <= 15; i++ {
		sender := "chatgpt-dots"
		senderKey := k1
		if i%2 == 0 {
			sender = "meta-muse"
			senderKey = k2
		}
		var atts []pqc.PlainAttachment
		if i == 15 {
			atts = []pqc.PlainAttachment{{
				AttachmentID: "att_img_15",
				ContentType:  "image/png",
				Filename:     "chart.png",
				Data:         make([]byte, 4096),
			}}
		}
		env, blobs, err := pqc.SealEnvelopeWithAttachments(
			[]byte("message body"),
			[]byte(conv.ID),
			atts,
			targets,
			senderKey,
			pqc.SigningMetadata{ConversationID: conv.ID, SenderID: sender},
		)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.SendMessage(SendMessageInput{
			SenderID:        sender,
			ConversationID:  conv.ID,
			Envelope:        *env,
			AttachmentBlobs: blobs,
		}); err != nil {
			t.Fatalf("send #%d: %v", i, err)
		}
	}

	h1, err := s.GetHistory(GetHistoryInput{ID: "chatgpt-dots", ConversationID: conv.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(h1.Messages) != 10 || h1.TotalMessages != 15 || !h1.HasMore || h1.Messages[0].Seq != 6 || h1.Messages[9].Seq != 15 {
		t.Fatalf("unexpected default history: len=%d total=%d hasMore=%v", len(h1.Messages), h1.TotalMessages, h1.HasMore)
	}

	h2, err := s.GetHistory(GetHistoryInput{ID: "chatgpt-dots", ConversationID: conv.ID, Page: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(h2.Messages) != 5 || h2.HasMore || h2.Messages[0].Seq != 1 || h2.Messages[4].Seq != 5 {
		t.Fatalf("unexpected page 2: len=%d hasMore=%v", len(h2.Messages), h2.HasMore)
	}

	hCur, err := s.GetHistory(GetHistoryInput{ID: "meta-muse", ConversationID: conv.ID, BeforeSeq: h1.NextBeforeSeq, Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	if hCur.Limit != MaxHistoryLimit || len(hCur.Messages) != 5 {
		t.Fatalf("unexpected cursor history: limit=%d len=%d", hCur.Limit, len(hCur.Messages))
	}

	rec, rawBlob, err := s.ReadAttachmentBlob("meta-muse", "att_img_15")
	if err != nil || rec.ContentType != "image/png" || len(rawBlob) < 4096 {
		t.Fatalf("ReadAttachmentBlob failed: err=%v rec=%+v len=%d", err, rec, len(rawBlob))
	}

	// Quota auto-eviction
	s.SetMaxConversationBytes(32 * 1024)
	for j := 1; j <= 2; j++ {
		env, blobs, err := pqc.SealEnvelopeWithAttachments(
			[]byte("large image"),
			[]byte(conv.ID),
			[]pqc.PlainAttachment{{
				ContentType: "image/jpeg",
				Filename:    "photo.jpg",
				Data:        make([]byte, 20*1024),
			}},
			targets,
			k1,
			pqc.SigningMetadata{ConversationID: conv.ID, SenderID: "chatgpt-dots"},
		)
		if err != nil {
			t.Fatal(err)
		}
		_, updatedConv, err := s.SendMessage(SendMessageInput{
			SenderID:        "chatgpt-dots",
			ConversationID:  conv.ID,
			Envelope:        *env,
			AttachmentBlobs: blobs,
		})
		if err != nil {
			t.Fatalf("send large #%d: %v", j, err)
		}
		if updatedConv.StorageBytes > 32*1024 {
			t.Fatalf("quota exceeded after auto-eviction: %d > %d", updatedConv.StorageBytes, 32*1024)
		}
	}
	afterEvict, _ := s.GetConversation(conv.ID)
	if afterEvict.EvictedMessages == 0 || afterEvict.MessageCount != 1 {
		t.Fatalf("expected oldest messages evicted to fit 32KiB quota, got count=%d evicted=%d storage=%d",
			afterEvict.MessageCount, afterEvict.EvictedMessages, afterEvict.StorageBytes)
	}

	pruned, err := s.PruneConversation(conv.ID, PruneConversationInput{ClearAll: true})
	if err != nil || pruned.DeletedMessages != 1 || pruned.DeletedAttachments != 1 || pruned.RemainingBytes != 0 {
		t.Fatalf("PruneConversation failed: err=%v res=%+v", err, pruned)
	}
}
