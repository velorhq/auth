package service

import (
	"crypto/sha256"
	"encoding/hex"
)

func getSha256Hash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
