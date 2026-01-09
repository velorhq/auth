package security

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"time"
)

const (
	// HMAC timestamp window (5 minutes)
	HMACTimeWindow = 30 * time.Second
)

// GenerateHMAC generates a HMAC signature for request validation
// Format: HMAC-SHA256(sharedSecret. timestamp + requestBody)
func GenerateHMAC(sharedSecret string, timestamp int64, requestBody string) string {
	h := hmac.New(sha256.New, []byte(sharedSecret))
	message := fmt.Sprintf("%d%s", timestamp, requestBody)
	h.Write([]byte(message))
	return hex.EncodeToString(h.Sum(nil))
}

func ValidateHMAC(sharedSecret, signature string, timestamp int64, requestBody string) error {
	// Check if timestamp if within acceptable window
	now := time.Now().Unix()
	diff := now - timestamp

	if diff < 0 {
		diff = -diff
	}

	if diff > int64(HMACTimeWindow.Seconds()) {
		return fmt.Errorf("timestamp is outside acceptable window")
	}

	// Genereate expected signature
	expectedSignature := GenerateHMAC(sharedSecret, timestamp, requestBody)

	if !ConstantTimeCompare(signature, expectedSignature) {
		return fmt.Errorf("invalid HMAC signature")
	}

	return nil
}
