package store

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
)

// Small crypto/encoding helpers shared by the store files.

func sha256Sum(b []byte) []byte {
	sum := sha256.Sum256(b)
	return sum[:]
}

func hexEncode(b []byte) string { return hex.EncodeToString(b) }

func randRead(b []byte) (int, error) { return rand.Read(b) }
