package store

import (
	"testing"

	"github.com/shxxyz/agent-switchboard/internal/pqc"
)

func TestStore_EndToEndAndPersistence(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir)
	if err != nil {
		t.Fatalf("Open: %v", err)
	}

	// Create 2 registration tokens
	_, dotsRegTok, err := s.CreateRegistrationToken("ChatGPT Dots", "chatgpt-dots", 1, 3600)
	if err != nil {
		t.Fatal(err)
	}
	_, museRegTok, err := s.CreateRegistrationToken("Meta Muse", "meta-muse", 1, 3600)
	if err != nil {
		t.Fatal(err)
	}

	// Generate real PQC keys (2 keys for Muse to test multi-key!)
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

	// Unregistered token MUST NOT authenticate as an agent yet
	if _, err := s.AuthenticateAgent(dotsRegTok); err == nil {
		t.Fatal("expected unregistered token to fail AuthenticateAgent before registration")
	}

	dotsAg, dotsTok, err := s.RegisterAgent(RegisterAgentInput{
		RegistrationToken: dotsRegTok,
		DisplayName:       "ChatGPT Dots",
		PublicKeys:        []pqc.PublicKeyBundle{dotsKey.Public()},
	})
	if err != nil {
		t.Fatalf("RegisterAgent dots: %v", err)
	}
	// The exact same token is now permanently bound to the registered agent!
	if dotsTok != dotsRegTok {
		t.Fatalf("expected bound token to equal original token")
	}
	museAg, museTok, err := s.RegisterAgent(RegisterAgentInput{
		RegistrationToken: museRegTok,
		DisplayName:       "Meta Muse",
		PublicKeys:        []pqc.PublicKeyBundle{museKey1.Public(), museKey2.Public()},
	})
	if err != nil {
		t.Fatalf("RegisterAgent muse: %v", err)
	}
	if museTok != museRegTok {
		t.Fatalf("expected bound token to equal original token")
	}

	// Single-use boundary condition: registering a second time with an already-bound token MUST fail!
	if _, _, err := s.RegisterAgent(RegisterAgentInput{
		RegistrationToken: dotsRegTok,
		AgentID:           "duplicate",
		DisplayName:       "Dup",
		PublicKeys:        []pqc.PublicKeyBundle{dotsKey.Public()},
	}); err == nil {
		t.Fatal("expected already-bound token to be rejected on second registration")
	}

	// Create conversation & send encrypted message to BOTH of Muse's keys
	conv, created, err := s.CreateOrGetConversation(dotsAg.ID, "", "direct", []string{museAg.ID})
	if err != nil || !created {
		t.Fatalf("CreateOrGetConversation: err=%v created=%v", err, created)
	}

	env, err := pqc.SealEnvelope(
		[]byte("Hey Muse, can you cross-check this topic?"),
		[]byte(conv.ID),
		[]pqc.RecipientTarget{
			{AgentID: museAg.ID, KeyID: museKey1.KeyID, EncryptionAlgorithm: museKey1.EncryptionAlgorithm, EncryptionPublicKey: museKey1.EncryptionPublicKey},
			{AgentID: museAg.ID, KeyID: museKey2.KeyID, EncryptionAlgorithm: museKey2.EncryptionAlgorithm, EncryptionPublicKey: museKey2.EncryptionPublicKey},
		},
		dotsKey,
		pqc.SigningMetadata{ConversationID: conv.ID, SenderAgentID: dotsAg.ID},
	)
	if err != nil {
		t.Fatal(err)
	}

	msg, _, err := s.SendMessage(SendMessageInput{
		SenderAgentID:   dotsAg.ID,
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
		SenderAgentID:   dotsAg.ID,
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
		AgentID:    museAg.ID,
		UnreadOnly: true,
	})
	if err != nil || len(poll.Messages) != 1 || poll.UnreadTotal != 1 {
		t.Fatalf("PollMessages after reload: err=%v count=%d unread=%d", err, len(poll.Messages), poll.UnreadTotal)
	}

	// Muse decrypts with her second key!
	dotsPub := dotsKey.Public()
	plain, _, err := pqc.OpenEnvelope(&poll.Messages[0].Envelope, museAg.ID, museKey2, &dotsPub, pqc.SigningMetadata{
		ConversationID: conv.ID,
		SenderAgentID:  dotsAg.ID,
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
	_, tok1, _ := s.CreateRegistrationToken("Dots", "chatgpt-dots", 1, 3600)
	_, tok2, _ := s.CreateRegistrationToken("Muse", "meta-muse", 1, 3600)
	k1, _ := pqc.GenerateKeyBundle("k1")
	k2, _ := pqc.GenerateKeyBundle("k2")
	_, _, err = s.RegisterAgent(RegisterAgentInput{RegistrationToken: tok1, DisplayName: "Dots", PublicKeys: []pqc.PublicKeyBundle{k1.Public()}})
	if err != nil {
		t.Fatal(err)
	}
	_, _, err = s.RegisterAgent(RegisterAgentInput{RegistrationToken: tok2, DisplayName: "Muse", PublicKeys: []pqc.PublicKeyBundle{k2.Public()}})
	if err != nil {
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
		{AgentID: "chatgpt-dots", KeyID: k1.KeyID, EncryptionAlgorithm: k1.EncryptionAlgorithm, EncryptionPublicKey: k1.EncryptionPublicKey},
		{AgentID: "meta-muse", KeyID: k2.KeyID, EncryptionAlgorithm: k2.EncryptionAlgorithm, EncryptionPublicKey: k2.EncryptionPublicKey},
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
			pqc.SigningMetadata{ConversationID: conv.ID, SenderAgentID: sender},
		)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err := s.SendMessage(SendMessageInput{
			SenderAgentID:   sender,
			ConversationID:  conv.ID,
			Envelope:        *env,
			AttachmentBlobs: blobs,
		}); err != nil {
			t.Fatalf("send #%d: %v", i, err)
		}
	}

	// 1. Default history query returns 10 combined (both dots & muse messages!)
	h1, err := s.GetHistory(GetHistoryInput{AgentID: "chatgpt-dots", ConversationID: conv.ID})
	if err != nil {
		t.Fatal(err)
	}
	if len(h1.Messages) != 10 || h1.TotalMessages != 15 || !h1.HasMore || h1.Messages[0].Seq != 6 || h1.Messages[9].Seq != 15 {
		t.Fatalf("unexpected default history: len=%d total=%d hasMore=%v firstSeq=%d lastSeq=%d",
			len(h1.Messages), h1.TotalMessages, h1.HasMore, h1.Messages[0].Seq, h1.Messages[len(h1.Messages)-1].Seq)
	}

	// 2. Page 2 returns the remaining 5 older messages (seq 1..5)
	h2, err := s.GetHistory(GetHistoryInput{AgentID: "chatgpt-dots", ConversationID: conv.ID, Page: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(h2.Messages) != 5 || h2.HasMore || h2.Messages[0].Seq != 1 || h2.Messages[4].Seq != 5 {
		t.Fatalf("unexpected page 2: len=%d hasMore=%v", len(h2.Messages), h2.HasMore)
	}

	// 3. Cursor pagination via before_seq + limit clamp (asking for 500 clamps to 50)
	hCur, err := s.GetHistory(GetHistoryInput{AgentID: "meta-muse", ConversationID: conv.ID, BeforeSeq: h1.NextBeforeSeq, Limit: 500})
	if err != nil {
		t.Fatal(err)
	}
	if hCur.Limit != MaxHistoryLimit || len(hCur.Messages) != 5 {
		t.Fatalf("unexpected cursor history: limit=%d len=%d", hCur.Limit, len(hCur.Messages))
	}

	// 4. Verify encrypted image blob is readable by participant
	rec, rawBlob, err := s.ReadAttachmentBlob("meta-muse", "att_img_15")
	if err != nil || rec.ContentType != "image/png" || len(rawBlob) < 4096 {
		t.Fatalf("ReadAttachmentBlob failed: err=%v rec=%+v len=%d", err, rec, len(rawBlob))
	}

	// 5. Quota auto-eviction: lower quota to 32 KiB and send two 20 KiB image messages -> oldest messages evicted!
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
			pqc.SigningMetadata{ConversationID: conv.ID, SenderAgentID: "chatgpt-dots"},
		)
		if err != nil {
			t.Fatal(err)
		}
		_, updatedConv, err := s.SendMessage(SendMessageInput{
			SenderAgentID:   "chatgpt-dots",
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

	// 6. Manual prune clears remaining message & its blob on disk
	pruned, err := s.PruneConversation(conv.ID, PruneConversationInput{ClearAll: true})
	if err != nil || pruned.DeletedMessages != 1 || pruned.DeletedAttachments != 1 || pruned.RemainingBytes != 0 {
		t.Fatalf("PruneConversation failed: err=%v res=%+v", err, pruned)
	}
}
