package pqc

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ed25519"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

const (
	// EnvelopeVersion is the current wire format version for E2EE messages.
	EnvelopeVersion = "pqc-e2ee-v1"

	// Default symmetric AEAD cipher for message payloads (256-bit key for Grover resistance).
	CipherAES256GCM = "aes-256-gcm"

	// Supported hybrid post-quantum signature algorithms.
	SigAlgMLDSA44Ed25519 = "mldsa44-ed25519"
	SigAlgMLDSA65Ed25519 = "mldsa65-ed25519"
	SigAlgMLDSA87Ed25519 = "mldsa87-ed25519"

	// Supported hybrid post-quantum KEM algorithms (RFC 9180 HPKE).
	KEMAlgMLKEM768X25519 = "mlkem768-x25519"
	KEMAlgMLKEM1024P384  = "mlkem1024-p384"

	sigContextPrefix = "agent-switchboard:pqc-e2ee-v1"
	cekWrapInfoBase  = "agent-switchboard:cek-wrap:v1"
	attKeyInfoBase   = "agent-switchboard:att-key:v1"

	cekSize   = 32
	nonceSize = 12
)

// KeyBundle represents a complete hybrid post-quantum key pair (encryption + signing)
// held locally by an agent. Only the Public* fields are ever uploaded to the Switchboard server.
type KeyBundle struct {
	KeyID               string `json:"key_id"`
	Label               string `json:"label,omitempty"`
	EncryptionAlgorithm string `json:"encryption_algorithm"`
	EncryptionPublicKey string `json:"encryption_public_key"`
	EncryptionSecretKey string `json:"encryption_secret_key,omitempty"`
	SigningAlgorithm    string `json:"signing_algorithm"`
	SigningPublicKey    string `json:"signing_public_key"`
	SigningSecretKey    string `json:"signing_secret_key,omitempty"`
}

// PublicKeyBundle is the public-only view registered with the server and shared with peers.
type PublicKeyBundle struct {
	KeyID               string `json:"key_id"`
	Label               string `json:"label,omitempty"`
	EncryptionAlgorithm string `json:"encryption_algorithm"`
	EncryptionPublicKey string `json:"encryption_public_key"`
	SigningAlgorithm    string `json:"signing_algorithm"`
	SigningPublicKey    string `json:"signing_public_key"`
}

// RecipientTarget identifies a single recipient public key to wrap the CEK for.
// Passing multiple targets for the same agent supports multi-device/multi-key;
// passing targets across multiple agents supports group chats natively.
type RecipientTarget struct {
	AgentID             string `json:"agent_id"`
	KeyID               string `json:"key_id"`
	EncryptionAlgorithm string `json:"encryption_algorithm"`
	EncryptionPublicKey string `json:"encryption_public_key"`
}

// WrappedKey holds the HPKE-encrypted 256-bit Content Encryption Key for one target public key.
type WrappedKey struct {
	RecipientAgentID string `json:"recipient_agent_id"`
	RecipientKeyID   string `json:"recipient_key_id"`
	Algorithm        string `json:"algorithm"`
	WrappedCEK       string `json:"wrapped_cek"`
}

// HybridSignature holds both the post-quantum ML-DSA signature and classical Ed25519 signature.
// Both signatures MUST verify for a message to be accepted.
type HybridSignature struct {
	Algorithm        string `json:"algorithm"`
	SignerKeyID      string `json:"signer_key_id"`
	MLDSASignature   string `json:"mldsa_signature"`
	Ed25519Signature string `json:"ed25519_signature"`
}

// AttachmentRef binds an end-to-end encrypted raw binary attachment (e.g. image) to a message envelope.
// The raw encrypted bytes are stored/transferred as a binary stream (or inline base64 when sent via JSON/MCP)
// and authenticated via CiphertextSHA256 inside the hybrid ML-DSA+Ed25519 signature transcript.
type AttachmentRef struct {
	AttachmentID     string `json:"attachment_id"`
	ContentType      string `json:"content_type"`
	Filename         string `json:"filename,omitempty"`
	Nonce            string `json:"nonce"`
	CiphertextSHA256 string `json:"ciphertext_sha256"`
	SizeBytes        int64  `json:"size_bytes"`
}

// PlainAttachment is the client-side unencrypted image/file input to SealEnvelopeWithAttachments.
type PlainAttachment struct {
	AttachmentID string
	ContentType  string
	Filename     string
	Data         []byte
}

// Envelope is a zero-knowledge end-to-end encrypted, hybrid post-quantum signed message container.
type Envelope struct {
	Version     string          `json:"version"`
	Cipher      string          `json:"cipher"`
	Nonce       string          `json:"nonce"`
	Ciphertext  string          `json:"ciphertext"`
	AAD         string          `json:"aad,omitempty"`
	Attachments []AttachmentRef `json:"attachments,omitempty"`
	WrappedKeys []WrappedKey    `json:"wrapped_keys"`
	Signature   HybridSignature `json:"signature"`
}

// SigningMetadata binds routing context into the signature transcript so an envelope cannot be
// replayed into a different conversation or impersonated as another sender.
type SigningMetadata struct {
	ConversationID string
	SenderAgentID  string
}

func mldsaParamsForAlg(alg string) (mldsa.Parameters, error) {
	switch alg {
	case SigAlgMLDSA44Ed25519:
		return mldsa.MLDSA44(), nil
	case SigAlgMLDSA65Ed25519:
		return mldsa.MLDSA65(), nil
	case SigAlgMLDSA87Ed25519:
		return mldsa.MLDSA87(), nil
	default:
		return mldsa.Parameters{}, fmt.Errorf("unsupported hybrid signing algorithm %q (supported: %s, %s, %s)",
			alg, SigAlgMLDSA44Ed25519, SigAlgMLDSA65Ed25519, SigAlgMLDSA87Ed25519)
	}
}

func hpkeKEMForAlg(alg string) (hpke.KEM, error) {
	switch alg {
	case KEMAlgMLKEM768X25519:
		return hpke.MLKEM768X25519(), nil
	case KEMAlgMLKEM1024P384:
		return hpke.MLKEM1024P384(), nil
	default:
		return nil, fmt.Errorf("unsupported hybrid KEM algorithm %q (supported: %s, %s)",
			alg, KEMAlgMLKEM768X25519, KEMAlgMLKEM1024P384)
	}
}

// GenerateKeyBundle creates a new hybrid post-quantum key bundle using
// ML-KEM-768+X25519 (encryption) and ML-DSA-44+Ed25519 (signing) by default.
func GenerateKeyBundle(label string) (*KeyBundle, error) {
	return GenerateKeyBundleWithAlgorithms(label, KEMAlgMLKEM768X25519, SigAlgMLDSA44Ed25519)
}

// GenerateKeyBundleWithAlgorithms creates a hybrid PQC key bundle with explicit algorithms.
func GenerateKeyBundleWithAlgorithms(label, kemAlg, sigAlg string) (*KeyBundle, error) {
	kem, err := hpkeKEMForAlg(kemAlg)
	if err != nil {
		return nil, err
	}
	sigParams, err := mldsaParamsForAlg(sigAlg)
	if err != nil {
		return nil, err
	}

	// 1. Hybrid KEM key pair (ML-KEM-768 + X25519)
	encPriv, err := kem.GenerateKey()
	if err != nil {
		return nil, fmt.Errorf("generate %s key: %w", kemAlg, err)
	}
	encPrivBytes, err := encPriv.Bytes()
	if err != nil {
		return nil, fmt.Errorf("serialize %s private key: %w", kemAlg, err)
	}
	encPubBytes := encPriv.PublicKey().Bytes()

	// 2. Hybrid Signature key pair (ML-DSA + Ed25519)
	pqSignPriv, err := mldsa.GenerateKey(sigParams)
	if err != nil {
		return nil, fmt.Errorf("generate %s PQ key: %w", sigAlg, err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate ed25519 key: %w", err)
	}

	signPubBytes := append(append([]byte(nil), pqSignPriv.PublicKey().Bytes()...), edPub...)
	signPrivBytes := append(append([]byte(nil), pqSignPriv.Bytes()...), edPriv.Seed()...)

	encPubB64 := base64.StdEncoding.EncodeToString(encPubBytes)
	signPubB64 := base64.StdEncoding.EncodeToString(signPubBytes)
	keyID := DeriveKeyID(kemAlg, encPubBytes, sigAlg, signPubBytes)

	return &KeyBundle{
		KeyID:               keyID,
		Label:               label,
		EncryptionAlgorithm: kemAlg,
		EncryptionPublicKey: encPubB64,
		EncryptionSecretKey: base64.StdEncoding.EncodeToString(encPrivBytes),
		SigningAlgorithm:    sigAlg,
		SigningPublicKey:    signPubB64,
		SigningSecretKey:    base64.StdEncoding.EncodeToString(signPrivBytes),
	}, nil
}

// Public returns the public-only portion of a KeyBundle safe to transmit to the server.
func (kb *KeyBundle) Public() PublicKeyBundle {
	return PublicKeyBundle{
		KeyID:               kb.KeyID,
		Label:               kb.Label,
		EncryptionAlgorithm: kb.EncryptionAlgorithm,
		EncryptionPublicKey: kb.EncryptionPublicKey,
		SigningAlgorithm:    kb.SigningAlgorithm,
		SigningPublicKey:    kb.SigningPublicKey,
	}
}

// DeriveKeyID computes a stable, collision-resistant key fingerprint ID ("pqc_<16 hex>").
func DeriveKeyID(kemAlg string, encPub []byte, sigAlg string, signPub []byte) string {
	h := sha256.New()
	writeLP(h, []byte("agent-switchboard:key-id:v1"))
	writeLP(h, []byte(kemAlg))
	writeLP(h, encPub)
	writeLP(h, []byte(sigAlg))
	writeLP(h, signPub)
	sum := h.Sum(nil)
	return "pqc_" + hex.EncodeToString(sum[:12])
}

// ValidatePublicKeyBundle cryptographically parses and verifies both the hybrid KEM
// public key and the hybrid ML-DSA+Ed25519 signing public key.
// Returns the canonical key ID (either caller-provided if valid, or derived).
func ValidatePublicKeyBundle(pub *PublicKeyBundle) (string, error) {
	if pub == nil {
		return "", errors.New("public key bundle is nil")
	}
	if pub.EncryptionAlgorithm == "" {
		pub.EncryptionAlgorithm = KEMAlgMLKEM768X25519
	}
	if pub.SigningAlgorithm == "" {
		pub.SigningAlgorithm = SigAlgMLDSA44Ed25519
	}

	encPubBytes, err := decodeBase64(pub.EncryptionPublicKey)
	if err != nil {
		return "", fmt.Errorf("invalid encryption_public_key base64: %w", err)
	}
	kem, err := hpkeKEMForAlg(pub.EncryptionAlgorithm)
	if err != nil {
		return "", err
	}
	if _, err := kem.NewPublicKey(encPubBytes); err != nil {
		return "", fmt.Errorf("invalid %s public key: %w", pub.EncryptionAlgorithm, err)
	}

	signPubBytes, err := decodeBase64(pub.SigningPublicKey)
	if err != nil {
		return "", fmt.Errorf("invalid signing_public_key base64: %w", err)
	}
	if _, _, err := parseHybridSigningPublicKey(pub.SigningAlgorithm, signPubBytes); err != nil {
		return "", err
	}

	keyID := pub.KeyID
	if keyID == "" {
		keyID = DeriveKeyID(pub.EncryptionAlgorithm, encPubBytes, pub.SigningAlgorithm, signPubBytes)
	}
	return keyID, nil
}

func parseHybridSigningPublicKey(alg string, raw []byte) (*mldsa.PublicKey, ed25519.PublicKey, error) {
	params, err := mldsaParamsForAlg(alg)
	if err != nil {
		return nil, nil, err
	}
	if len(raw) <= ed25519.PublicKeySize {
		return nil, nil, fmt.Errorf("hybrid %s public key too short (%d bytes)", alg, len(raw))
	}
	pqLen := len(raw) - ed25519.PublicKeySize
	pqPub, err := mldsa.NewPublicKey(params, raw[:pqLen])
	if err != nil {
		return nil, nil, fmt.Errorf("invalid %s ML-DSA public key: %w", alg, err)
	}
	edPub := ed25519.PublicKey(raw[pqLen:])
	if len(edPub) != ed25519.PublicKeySize {
		return nil, nil, errors.New("invalid ed25519 public key length")
	}
	return pqPub, edPub, nil
}

func parseHybridSigningPrivateKey(alg string, raw []byte) (*mldsa.PrivateKey, ed25519.PrivateKey, error) {
	params, err := mldsaParamsForAlg(alg)
	if err != nil {
		return nil, nil, err
	}
	expected := mldsa.PrivateKeySize + ed25519.SeedSize
	if len(raw) != expected {
		return nil, nil, fmt.Errorf("hybrid %s private key must be %d bytes, got %d", alg, expected, len(raw))
	}
	pqPriv, err := mldsa.NewPrivateKey(params, raw[:mldsa.PrivateKeySize])
	if err != nil {
		return nil, nil, fmt.Errorf("invalid %s ML-DSA private key: %w", alg, err)
	}
	edPriv := ed25519.NewKeyFromSeed(raw[mldsa.PrivateKeySize:])
	return pqPriv, edPriv, nil
}

// SealEnvelope encrypts plaintext for one or more recipient public keys (supporting multiple
// keys per agent and multi-agent group conversations) and signs the canonical transcript
// using the sender's hybrid ML-DSA+Ed25519 private key.
func SealEnvelope(
	plaintext []byte,
	aad []byte,
	recipients []RecipientTarget,
	senderBundle *KeyBundle,
	meta SigningMetadata,
) (*Envelope, error) {
	env, _, err := SealEnvelopeWithAttachments(plaintext, aad, nil, recipients, senderBundle, meta)
	return env, err
}

// SealEnvelopeWithAttachments encrypts plaintext plus zero or more raw binary attachments (e.g. images).
// Each attachment is encrypted with an HKDF-derived 256-bit AES-GCM key from the message's CEK and returned
// as a raw encrypted binary byte slice keyed by attachment_id.
func SealEnvelopeWithAttachments(
	plaintext []byte,
	aad []byte,
	attachments []PlainAttachment,
	recipients []RecipientTarget,
	senderBundle *KeyBundle,
	meta SigningMetadata,
) (*Envelope, map[string][]byte, error) {
	if len(recipients) == 0 {
		return nil, nil, errors.New("at least one recipient public key is required")
	}
	if senderBundle == nil || senderBundle.SigningSecretKey == "" {
		return nil, nil, errors.New("sender signing secret key is required")
	}

	// 1. Generate random 256-bit Content Encryption Key & 96-bit nonce.
	cek := make([]byte, cekSize)
	if _, err := io.ReadFull(rand.Reader, cek); err != nil {
		return nil, nil, fmt.Errorf("generate CEK: %w", err)
	}
	nonce := make([]byte, nonceSize)
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, nil, fmt.Errorf("generate nonce: %w", err)
	}

	// 2. Encrypt plaintext with AES-256-GCM.
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, err
	}
	ciphertext := aead.Seal(nil, nonce, plaintext, aad)

	// 2b. Encrypt each raw binary attachment with an HKDF-derived subkey from CEK.
	var attRefs []AttachmentRef
	var encBlobs map[string][]byte
	if len(attachments) > 0 {
		attRefs = make([]AttachmentRef, 0, len(attachments))
		encBlobs = make(map[string][]byte, len(attachments))
		for i, att := range attachments {
			attID := att.AttachmentID
			if attID == "" {
				var rnd [8]byte
				_, _ = io.ReadFull(rand.Reader, rnd[:])
				attID = "att_" + hex.EncodeToString(rnd[:])
			}
			ct := att.ContentType
			if ct == "" {
				ct = "application/octet-stream"
			}
			attKey, err := deriveAttachmentKey(cek, attID)
			if err != nil {
				return nil, nil, fmt.Errorf("attachment[%d] derive key: %w", i, err)
			}
			attNonce := make([]byte, nonceSize)
			if _, err := io.ReadFull(rand.Reader, attNonce); err != nil {
				return nil, nil, fmt.Errorf("attachment[%d] nonce: %w", i, err)
			}
			ab, err := aes.NewCipher(attKey)
			if err != nil {
				return nil, nil, err
			}
			agcm, err := cipher.NewGCM(ab)
			if err != nil {
				return nil, nil, err
			}
			attAAD := attachmentAAD(meta.ConversationID, attID)
			encBytes := agcm.Seal(nil, attNonce, att.Data, attAAD)
			sum := sha256.Sum256(encBytes)

			attRefs = append(attRefs, AttachmentRef{
				AttachmentID:     attID,
				ContentType:      ct,
				Filename:         att.Filename,
				Nonce:            base64.StdEncoding.EncodeToString(attNonce),
				CiphertextSHA256: hex.EncodeToString(sum[:]),
				SizeBytes:        int64(len(encBytes)),
			})
			encBlobs[attID] = encBytes
		}
	}

	// 3. Wrap CEK for every target recipient key using Hybrid PQC HPKE.
	wrapped := make([]WrappedKey, 0, len(recipients))
	seen := make(map[string]struct{}, len(recipients))
	for _, r := range recipients {
		alg := r.EncryptionAlgorithm
		if alg == "" {
			alg = KEMAlgMLKEM768X25519
		}
		dedupKey := r.AgentID + ":" + r.KeyID
		if _, dup := seen[dedupKey]; dup {
			continue
		}
		seen[dedupKey] = struct{}{}

		kem, err := hpkeKEMForAlg(alg)
		if err != nil {
			return nil, nil, fmt.Errorf("recipient %s/%s: %w", r.AgentID, r.KeyID, err)
		}
		pubBytes, err := decodeBase64(r.EncryptionPublicKey)
		if err != nil {
			return nil, nil, fmt.Errorf("recipient %s/%s invalid public key: %w", r.AgentID, r.KeyID, err)
		}
		pk, err := kem.NewPublicKey(pubBytes)
		if err != nil {
			return nil, nil, fmt.Errorf("recipient %s/%s parse KEM key: %w", r.AgentID, r.KeyID, err)
		}
		info := cekWrapInfo(r.AgentID, r.KeyID)
		sealedCEK, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), info, cek)
		if err != nil {
			return nil, nil, fmt.Errorf("recipient %s/%s HPKE seal: %w", r.AgentID, r.KeyID, err)
		}
		wrapped = append(wrapped, WrappedKey{
			RecipientAgentID: r.AgentID,
			RecipientKeyID:   r.KeyID,
			Algorithm:        alg,
			WrappedCEK:       base64.StdEncoding.EncodeToString(sealedCEK),
		})
	}

	env := &Envelope{
		Version:     EnvelopeVersion,
		Cipher:      CipherAES256GCM,
		Nonce:       base64.StdEncoding.EncodeToString(nonce),
		Ciphertext:  base64.StdEncoding.EncodeToString(ciphertext),
		Attachments: attRefs,
		WrappedKeys: wrapped,
	}
	if len(aad) > 0 {
		env.AAD = base64.StdEncoding.EncodeToString(aad)
	}

	// 4. Sign the canonical transcript with hybrid ML-DSA + Ed25519.
	sigAlg := senderBundle.SigningAlgorithm
	if sigAlg == "" {
		sigAlg = SigAlgMLDSA44Ed25519
	}
	env.Signature = HybridSignature{
		Algorithm:   sigAlg,
		SignerKeyID: senderBundle.KeyID,
	}

	digest := EnvelopeSigningDigest(env, meta)
	signPrivBytes, err := decodeBase64(senderBundle.SigningSecretKey)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid sender signing_secret_key: %w", err)
	}
	pqPriv, edPriv, err := parseHybridSigningPrivateKey(sigAlg, signPrivBytes)
	if err != nil {
		return nil, nil, err
	}

	pqSig, err := pqPriv.Sign(rand.Reader, digest, &mldsa.Options{Context: sigContextPrefix})
	if err != nil {
		return nil, nil, fmt.Errorf("ML-DSA sign failed: %w", err)
	}
	edMsg := ed25519DomainMessage(digest)
	edSig := ed25519.Sign(edPriv, edMsg)

	env.Signature.MLDSASignature = base64.StdEncoding.EncodeToString(pqSig)
	env.Signature.Ed25519Signature = base64.StdEncoding.EncodeToString(edSig)

	return env, encBlobs, nil
}

// VerifyEnvelopeSignature validates the structural integrity of an envelope and verifies
// BOTH the ML-DSA post-quantum signature and the Ed25519 classical signature.
func VerifyEnvelopeSignature(env *Envelope, senderPub *PublicKeyBundle, meta SigningMetadata) error {
	if env == nil {
		return errors.New("envelope is nil")
	}
	if env.Version != EnvelopeVersion {
		return fmt.Errorf("unsupported envelope version %q", env.Version)
	}
	if env.Cipher != CipherAES256GCM {
		return fmt.Errorf("unsupported cipher %q", env.Cipher)
	}
	if len(env.WrappedKeys) == 0 {
		return errors.New("envelope has no wrapped_keys")
	}
	if senderPub == nil {
		return errors.New("sender public key is nil")
	}
	if env.Signature.SignerKeyID != senderPub.KeyID {
		return fmt.Errorf("signer_key_id mismatch: envelope=%q key=%q", env.Signature.SignerKeyID, senderPub.KeyID)
	}
	alg := env.Signature.Algorithm
	if alg == "" {
		return errors.New("missing signature algorithm")
	}
	if senderPub.SigningAlgorithm != alg {
		return fmt.Errorf("signature algorithm mismatch: envelope=%q registered=%q", alg, senderPub.SigningAlgorithm)
	}

	// Validate base64 fields exist and have valid lengths.
	nonce, err := decodeBase64(env.Nonce)
	if err != nil || len(nonce) != nonceSize {
		return errors.New("invalid AES-GCM nonce")
	}
	if _, err := decodeBase64(env.Ciphertext); err != nil {
		return errors.New("invalid ciphertext base64")
	}

	pubBytes, err := decodeBase64(senderPub.SigningPublicKey)
	if err != nil {
		return fmt.Errorf("invalid registered signing public key: %w", err)
	}
	pqPub, edPub, err := parseHybridSigningPublicKey(alg, pubBytes)
	if err != nil {
		return err
	}

	pqSig, err := decodeBase64(env.Signature.MLDSASignature)
	if err != nil {
		return fmt.Errorf("invalid mldsa_signature base64: %w", err)
	}
	edSig, err := decodeBase64(env.Signature.Ed25519Signature)
	if err != nil {
		return fmt.Errorf("invalid ed25519_signature base64: %w", err)
	}

	digest := EnvelopeSigningDigest(env, meta)

	// Component 1: Post-Quantum ML-DSA verification.
	if err := mldsa.Verify(pqPub, digest, pqSig, &mldsa.Options{Context: sigContextPrefix}); err != nil {
		return fmt.Errorf("ML-DSA signature verification failed: %w", err)
	}

	// Component 2: Classical Ed25519 verification.
	if !ed25519.Verify(edPub, ed25519DomainMessage(digest), edSig) {
		return errors.New("Ed25519 signature verification failed")
	}

	return nil
}

// OpenEnvelope verifies the sender's hybrid signature (if senderPub is provided) and
// decrypts the envelope using the recipient's hybrid KEM private key.
func OpenEnvelope(
	env *Envelope,
	recipientAgentID string,
	recipientBundle *KeyBundle,
	senderPub *PublicKeyBundle,
	meta SigningMetadata,
) (plaintext []byte, aad []byte, err error) {
	plaintext, aad, _, err = OpenEnvelopeWithAttachments(env, nil, recipientAgentID, recipientBundle, senderPub, meta)
	return plaintext, aad, err
}

// OpenEnvelopeWithAttachments verifies the envelope signature, decrypts the plaintext, and
// decrypts any supplied raw encrypted attachment blobs after checking their SHA-256 hashes.
func OpenEnvelopeWithAttachments(
	env *Envelope,
	encryptedBlobs map[string][]byte,
	recipientAgentID string,
	recipientBundle *KeyBundle,
	senderPub *PublicKeyBundle,
	meta SigningMetadata,
) (plaintext []byte, aad []byte, decryptedBlobs map[string][]byte, err error) {
	if env == nil {
		return nil, nil, nil, errors.New("envelope is nil")
	}
	if recipientBundle == nil || recipientBundle.EncryptionSecretKey == "" {
		return nil, nil, nil, errors.New("recipient encryption secret key is required")
	}
	if senderPub != nil {
		if err := VerifyEnvelopeSignature(env, senderPub, meta); err != nil {
			return nil, nil, nil, err
		}
	}

	cek, err := unwrapCEK(env, recipientAgentID, recipientBundle)
	if err != nil {
		return nil, nil, nil, err
	}

	nonce, err := decodeBase64(env.Nonce)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("invalid nonce: %w", err)
	}
	ciphertext, err := decodeBase64(env.Ciphertext)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("invalid ciphertext: %w", err)
	}
	if env.AAD != "" {
		aad, err = decodeBase64(env.AAD)
		if err != nil {
			return nil, nil, nil, fmt.Errorf("invalid AAD: %w", err)
		}
	}

	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, nil, nil, err
	}
	plaintext, err = aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, nil, nil, fmt.Errorf("AES-256-GCM decrypt failed: %w", err)
	}

	if len(encryptedBlobs) > 0 && len(env.Attachments) > 0 {
		decryptedBlobs = make(map[string][]byte, len(encryptedBlobs))
		for _, ref := range env.Attachments {
			encBytes, ok := encryptedBlobs[ref.AttachmentID]
			if !ok {
				continue
			}
			plainAtt, err := DecryptAttachmentStream(cek, meta.ConversationID, ref, encBytes)
			if err != nil {
				return nil, nil, nil, fmt.Errorf("decrypt attachment %s: %w", ref.AttachmentID, err)
			}
			decryptedBlobs[ref.AttachmentID] = plainAtt
		}
	}

	return plaintext, aad, decryptedBlobs, nil
}

// DecryptAttachmentStream verifies the encrypted blob's SHA-256 digest against the signed AttachmentRef
// and decrypts the raw binary stream using the HKDF-derived per-attachment AES-256-GCM key.
func DecryptAttachmentStream(cek []byte, convID string, ref AttachmentRef, encryptedBytes []byte) ([]byte, error) {
	sum := sha256.Sum256(encryptedBytes)
	gotHash := hex.EncodeToString(sum[:])
	if ref.CiphertextSHA256 != "" && gotHash != ref.CiphertextSHA256 {
		return nil, fmt.Errorf("attachment ciphertext_sha256 mismatch: got %s want %s", gotHash, ref.CiphertextSHA256)
	}
	attKey, err := deriveAttachmentKey(cek, ref.AttachmentID)
	if err != nil {
		return nil, err
	}
	attNonce, err := decodeBase64(ref.Nonce)
	if err != nil || len(attNonce) != nonceSize {
		return nil, errors.New("invalid attachment nonce")
	}
	ab, err := aes.NewCipher(attKey)
	if err != nil {
		return nil, err
	}
	agcm, err := cipher.NewGCM(ab)
	if err != nil {
		return nil, err
	}
	return agcm.Open(nil, attNonce, encryptedBytes, attachmentAAD(convID, ref.AttachmentID))
}

func unwrapCEK(env *Envelope, recipientAgentID string, recipientBundle *KeyBundle) ([]byte, error) {
	var match *WrappedKey
	for i := range env.WrappedKeys {
		wk := &env.WrappedKeys[i]
		if wk.RecipientKeyID == recipientBundle.KeyID &&
			(recipientAgentID == "" || wk.RecipientAgentID == recipientAgentID) {
			match = wk
			break
		}
	}
	if match == nil {
		return nil, fmt.Errorf("no wrapped key found for agent=%q key_id=%q", recipientAgentID, recipientBundle.KeyID)
	}
	kem, err := hpkeKEMForAlg(match.Algorithm)
	if err != nil {
		return nil, err
	}
	privBytes, err := decodeBase64(recipientBundle.EncryptionSecretKey)
	if err != nil {
		return nil, fmt.Errorf("invalid recipient encryption_secret_key: %w", err)
	}
	privKey, err := kem.NewPrivateKey(privBytes)
	if err != nil {
		return nil, fmt.Errorf("parse recipient KEM private key: %w", err)
	}
	sealedCEK, err := decodeBase64(match.WrappedCEK)
	if err != nil {
		return nil, fmt.Errorf("invalid wrapped_cek base64: %w", err)
	}
	info := cekWrapInfo(match.RecipientAgentID, match.RecipientKeyID)
	cek, err := hpke.Open(privKey, hpke.HKDFSHA256(), hpke.AES256GCM(), info, sealedCEK)
	if err != nil {
		return nil, fmt.Errorf("HPKE open CEK failed: %w", err)
	}
	if len(cek) != cekSize {
		return nil, fmt.Errorf("unexpected CEK size %d", len(cek))
	}
	return cek, nil
}

// EnvelopeSigningDigest computes a deterministic length-prefixed SHA-256 transcript digest
// covering the routing metadata, ciphertext, AAD, all wrapped keys, and signature header.
func EnvelopeSigningDigest(env *Envelope, meta SigningMetadata) []byte {
	h := sha256.New()
	writeLP(h, []byte(sigContextPrefix))
	writeLP(h, []byte(meta.ConversationID))
	writeLP(h, []byte(meta.SenderAgentID))
	writeLP(h, []byte(env.Version))
	writeLP(h, []byte(env.Cipher))
	writeLP(h, []byte(env.Nonce))
	writeLP(h, []byte(env.Ciphertext))
	writeLP(h, []byte(env.AAD))
	writeLP(h, []byte(env.Signature.Algorithm))
	writeLP(h, []byte(env.Signature.SignerKeyID))

	var countBuf [4]byte
	binary.BigEndian.PutUint32(countBuf[:], uint32(len(env.WrappedKeys)))
	h.Write(countBuf[:])
	for _, wk := range env.WrappedKeys {
		writeLP(h, []byte(wk.RecipientAgentID))
		writeLP(h, []byte(wk.RecipientKeyID))
		writeLP(h, []byte(wk.Algorithm))
		writeLP(h, []byte(wk.WrappedCEK))
	}
	if len(env.Attachments) > 0 {
		var attCount [4]byte
		binary.BigEndian.PutUint32(attCount[:], uint32(len(env.Attachments)))
		h.Write(attCount[:])
		for _, att := range env.Attachments {
			writeLP(h, []byte(att.AttachmentID))
			writeLP(h, []byte(att.ContentType))
			writeLP(h, []byte(att.Filename))
			writeLP(h, []byte(att.Nonce))
			writeLP(h, []byte(att.CiphertextSHA256))
			var szBuf [8]byte
			binary.BigEndian.PutUint64(szBuf[:], uint64(att.SizeBytes))
			h.Write(szBuf[:])
		}
	}
	return h.Sum(nil)
}

func deriveAttachmentKey(cek []byte, attachmentID string) ([]byte, error) {
	return hkdf.Key(sha256.New, cek, nil, attKeyInfoBase+":"+attachmentID, cekSize)
}

func attachmentAAD(convID, attachmentID string) []byte {
	return []byte("att:" + convID + ":" + attachmentID)
}

func cekWrapInfo(agentID, keyID string) []byte {
	var b bytes.Buffer
	b.WriteString(cekWrapInfoBase)
	b.WriteByte(':')
	b.WriteString(agentID)
	b.WriteByte(':')
	b.WriteString(keyID)
	return b.Bytes()
}

func ed25519DomainMessage(digest []byte) []byte {
	out := make([]byte, 0, len(sigContextPrefix)+1+len(digest))
	out = append(out, sigContextPrefix...)
	out = append(out, 0x00)
	out = append(out, digest...)
	return out
}

func writeLP(w io.Writer, data []byte) {
	var lenBuf [4]byte
	binary.BigEndian.PutUint32(lenBuf[:], uint32(len(data)))
	_, _ = w.Write(lenBuf[:])
	_, _ = w.Write(data)
}

func decodeBase64(s string) ([]byte, error) {
	if s == "" {
		return nil, errors.New("empty base64 string")
	}
	return base64.StdEncoding.DecodeString(s)
}
