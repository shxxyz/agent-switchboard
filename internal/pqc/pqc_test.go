package pqc

import (
	"bytes"
	"encoding/base64"
	"testing"
)

func TestHybridPQC_MultiKeyAndGroupChat(t *testing.T) {
	// ChatGPT Dots has 2 keypairs (e.g., primary + backup)
	dotsKey1, err := GenerateKeyBundle("dots-primary")
	if err != nil {
		t.Fatalf("generate dotsKey1: %v", err)
	}
	dotsKey2, err := GenerateKeyBundle("dots-secondary")
	if err != nil {
		t.Fatalf("generate dotsKey2: %v", err)
	}

	// Meta Muse has 2 keypairs
	museKey1, err := GenerateKeyBundle("muse-primary")
	if err != nil {
		t.Fatalf("generate museKey1: %v", err)
	}
	museKey2, err := GenerateKeyBundle("muse-mobile")
	if err != nil {
		t.Fatalf("generate museKey2: %v", err)
	}

	// Third agent in a group chat using stronger PQC parameter set
	geminiKey, err := GenerateKeyBundleWithAlgorithms("gemini-main", KEMAlgMLKEM1024P384, SigAlgMLDSA65Ed25519)
	if err != nil {
		t.Fatalf("generate geminiKey: %v", err)
	}

	// Unrelated eavesdropper
	eveKey, err := GenerateKeyBundle("eve")
	if err != nil {
		t.Fatalf("generate eveKey: %v", err)
	}

	// Validate all public bundles as the server would during registration
	for _, kb := range []*KeyBundle{dotsKey1, dotsKey2, museKey1, museKey2, geminiKey} {
		pub := kb.Public()
		id, err := ValidatePublicKeyBundle(&pub)
		if err != nil {
			t.Fatalf("ValidatePublicKeyBundle(%s): %v", kb.Label, err)
		}
		if id != kb.KeyID {
			t.Fatalf("unexpected key ID: got %q want %q", id, kb.KeyID)
		}
	}

	plaintext := []byte(`{"task":"synthesize market report","notes":"Dots handles reasoning, Muse handles social context"}`)
	aad := []byte("conv_group_01")
	meta := SigningMetadata{
		ConversationID: "conv_group_01",
		SenderAgentID:  "chatgpt-dots",
	}

	// Encrypt once to ALL keys of ALL recipients (including sender's own keys for history sync)
	targets := []RecipientTarget{
		{AgentID: "chatgpt-dots", KeyID: dotsKey1.KeyID, EncryptionAlgorithm: dotsKey1.EncryptionAlgorithm, EncryptionPublicKey: dotsKey1.EncryptionPublicKey},
		{AgentID: "chatgpt-dots", KeyID: dotsKey2.KeyID, EncryptionAlgorithm: dotsKey2.EncryptionAlgorithm, EncryptionPublicKey: dotsKey2.EncryptionPublicKey},
		{AgentID: "meta-muse", KeyID: museKey1.KeyID, EncryptionAlgorithm: museKey1.EncryptionAlgorithm, EncryptionPublicKey: museKey1.EncryptionPublicKey},
		{AgentID: "meta-muse", KeyID: museKey2.KeyID, EncryptionAlgorithm: museKey2.EncryptionAlgorithm, EncryptionPublicKey: museKey2.EncryptionPublicKey},
		{AgentID: "gemini", KeyID: geminiKey.KeyID, EncryptionAlgorithm: geminiKey.EncryptionAlgorithm, EncryptionPublicKey: geminiKey.EncryptionPublicKey},
	}

	env, err := SealEnvelope(plaintext, aad, targets, dotsKey1, meta)
	if err != nil {
		t.Fatalf("SealEnvelope: %v", err)
	}
	if len(env.WrappedKeys) != 5 {
		t.Fatalf("expected 5 wrapped keys, got %d", len(env.WrappedKeys))
	}

	dotsPub := dotsKey1.Public()

	// Every authorized agent & every one of its keys must decrypt & verify cleanly
	cases := []struct {
		agentID string
		bundle  *KeyBundle
	}{
		{"chatgpt-dots", dotsKey1},
		{"chatgpt-dots", dotsKey2},
		{"meta-muse", museKey1},
		{"meta-muse", museKey2},
		{"gemini", geminiKey},
	}
	for _, tc := range cases {
		gotPlain, gotAAD, err := OpenEnvelope(env, tc.agentID, tc.bundle, &dotsPub, meta)
		if err != nil {
			t.Fatalf("OpenEnvelope(%s/%s): %v", tc.agentID, tc.bundle.Label, err)
		}
		if !bytes.Equal(gotPlain, plaintext) {
			t.Fatalf("plaintext mismatch for %s/%s", tc.agentID, tc.bundle.Label)
		}
		if !bytes.Equal(gotAAD, aad) {
			t.Fatalf("AAD mismatch for %s/%s", tc.agentID, tc.bundle.Label)
		}
	}

	// Eavesdropper cannot open
	if _, _, err := OpenEnvelope(env, "eve", eveKey, &dotsPub, meta); err == nil {
		t.Fatal("expected eavesdropper OpenEnvelope to fail")
	}
}

func TestHybridPQC_BothSignatureComponentsEnforced(t *testing.T) {
	sender, err := GenerateKeyBundle("sender")
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := GenerateKeyBundle("recipient")
	if err != nil {
		t.Fatal(err)
	}
	meta := SigningMetadata{ConversationID: "conv_1", SenderAgentID: "chatgpt-dots"}
	env, err := SealEnvelope(
		[]byte("hello post-quantum world"),
		nil,
		[]RecipientTarget{{
			AgentID:             "meta-muse",
			KeyID:               recipient.KeyID,
			EncryptionAlgorithm: recipient.EncryptionAlgorithm,
			EncryptionPublicKey: recipient.EncryptionPublicKey,
		}},
		sender,
		meta,
	)
	if err != nil {
		t.Fatal(err)
	}
	senderPub := sender.Public()

	// Baseline valid
	if err := VerifyEnvelopeSignature(env, &senderPub, meta); err != nil {
		t.Fatalf("baseline verify failed: %v", err)
	}

	// 1. Corrupt ONLY ML-DSA-44 signature -> MUST fail
	corruptPQ := *env
	rawPQ, _ := base64.StdEncoding.DecodeString(env.Signature.MLDSASignature)
	rawPQ[0] ^= 0xff
	corruptPQ.Signature.MLDSASignature = base64.StdEncoding.EncodeToString(rawPQ)
	if err := VerifyEnvelopeSignature(&corruptPQ, &senderPub, meta); err == nil {
		t.Fatal("expected verification to fail when ML-DSA signature is tampered")
	}

	// 2. Corrupt ONLY Ed25519 signature -> MUST fail
	corruptEd := *env
	rawEd, _ := base64.StdEncoding.DecodeString(env.Signature.Ed25519Signature)
	rawEd[0] ^= 0xff
	corruptEd.Signature.Ed25519Signature = base64.StdEncoding.EncodeToString(rawEd)
	if err := VerifyEnvelopeSignature(&corruptEd, &senderPub, meta); err == nil {
		t.Fatal("expected verification to fail when Ed25519 signature is tampered")
	}

	// 3. Replay into a different conversation -> MUST fail
	wrongConvMeta := SigningMetadata{ConversationID: "conv_other", SenderAgentID: "chatgpt-dots"}
	if err := VerifyEnvelopeSignature(env, &senderPub, wrongConvMeta); err == nil {
		t.Fatal("expected verification to fail on conversation_id replay")
	}

	// 4. Tamper ciphertext -> MUST fail
	corruptCT := *env
	rawCT, _ := base64.StdEncoding.DecodeString(env.Ciphertext)
	rawCT[0] ^= 0x01
	corruptCT.Ciphertext = base64.StdEncoding.EncodeToString(rawCT)
	if err := VerifyEnvelopeSignature(&corruptCT, &senderPub, meta); err == nil {
		t.Fatal("expected verification to fail on ciphertext tamper")
	}
}

func TestHybridPQC_EncryptedImageAttachment(t *testing.T) {
	sender, err := GenerateKeyBundle("dots")
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := GenerateKeyBundle("muse")
	if err != nil {
		t.Fatal(err)
	}

	// Minimal PNG header + payload bytes
	fakePNG := append([]byte{0x89, 'P', 'N', 'G', '\r', '\n', 0x1a, '\n'}, bytes.Repeat([]byte{0x42, 0x7f, 0x13}, 512)...)
	meta := SigningMetadata{ConversationID: "conv_img", SenderAgentID: "chatgpt-dots"}

	env, encBlobs, err := SealEnvelopeWithAttachments(
		[]byte("Here is the architecture diagram screenshot"),
		[]byte(meta.ConversationID),
		[]PlainAttachment{{
			AttachmentID: "att_chart_01",
			ContentType:  "image/png",
			Filename:     "architecture.png",
			Data:         fakePNG,
		}},
		[]RecipientTarget{{
			AgentID:             "meta-muse",
			KeyID:               recipient.KeyID,
			EncryptionAlgorithm: recipient.EncryptionAlgorithm,
			EncryptionPublicKey: recipient.EncryptionPublicKey,
		}},
		sender,
		meta,
	)
	if err != nil {
		t.Fatalf("SealEnvelopeWithAttachments: %v", err)
	}
	if len(env.Attachments) != 1 || len(encBlobs["att_chart_01"]) == 0 {
		t.Fatalf("expected 1 encrypted binary attachment")
	}
	if bytes.Contains(encBlobs["att_chart_01"], []byte("PNG")) {
		t.Fatal("encrypted blob still contains plaintext PNG signature!")
	}

	senderPub := sender.Public()
	plain, _, decBlobs, err := OpenEnvelopeWithAttachments(env, encBlobs, "meta-muse", recipient, &senderPub, meta)
	if err != nil {
		t.Fatalf("OpenEnvelopeWithAttachments: %v", err)
	}
	if string(plain) != "Here is the architecture diagram screenshot" {
		t.Fatalf("unexpected text: %q", string(plain))
	}
	if !bytes.Equal(decBlobs["att_chart_01"], fakePNG) {
		t.Fatal("decrypted PNG bytes mismatch")
	}

	// Tampering with 1 byte of the encrypted binary image stream MUST fail!
	tampered := append([]byte(nil), encBlobs["att_chart_01"]...)
	tampered[10] ^= 0xff
	if _, _, _, err := OpenEnvelopeWithAttachments(env, map[string][]byte{"att_chart_01": tampered}, "meta-muse", recipient, &senderPub, meta); err == nil {
		t.Fatal("expected tampered encrypted binary attachment to fail verification")
	}
}
