package security

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"io"

	"golang.org/x/crypto/argon2"
)

const (
	// Argon2id parameters
	ArgonTime      = 3
	ArgonMemory    = 64 * 1024 // 64 mb
	ArgonThreads   = 4
	ArgonKeyLength = 32
	SaltLength     = 16
)

// HashPassword hashes a password using Argon2id
func HashPassword(password string) (string, error) {
	salt := make([]byte, SaltLength)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("failed to generate salt: %w", err)
	}

	hash := argon2.IDKey([]byte(password), salt, ArgonTime, ArgonMemory, ArgonThreads, ArgonKeyLength)

	// Format: $argon2id$salt$hash (base64 encoded)
	encoded := fmt.Sprintf("$argon2id$%s$%s", base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(hash))

	return encoded, nil
}

// VerifyPassword verifies a password against an Argon2id hash using constant time compare
func VerifyPassword(password, encodedHash string) (bool, error) {
	var salt, hash []byte

	// Parse the encoded hash
	_, err := fmt.Sscanf(encodedHash, "$argon2id$%s$%s", &salt, &hash)
	if err != nil {
		return false, fmt.Errorf("invalid hash format: %w", err)
	}

	saltBytes, err := base64.RawStdEncoding.DecodeString(string(salt))
	if err != nil {
		return false, fmt.Errorf("failed to decode salt: %w", err)
	}

	hashBytes, err := base64.RawStdEncoding.DecodeString(string(hash))
	if err != nil {
		return false, fmt.Errorf("failed to decode hash: %w", err)
	}

	// Compute hash for provided password
	computedHash := argon2.IDKey([]byte(password), saltBytes, ArgonTime, ArgonMemory, ArgonThreads, ArgonKeyLength)

	return subtle.ConstantTimeCompare(hashBytes, computedHash) == 1, nil
}

// GenerateSecureToken generates a cryptographically secure random token
func GenerateSecureToken(length int) (string, error) {
	bytes := make([]byte, length)
	if _, err := rand.Read(bytes); err != nil {
		return "", fmt.Errorf("failed to generate token: %w", err)
	}
	return base64.URLEncoding.EncodeToString(bytes), nil
}

// GenerateOTP generates a 6-digit cryptographically secure OTP
func GenerateOTP() (string, error) {
	bytes := make([]byte, 3) // 3 bytes = 24 bits, this is enough for 6 digits
	if _, err := rand.Read(bytes); err != nil {
		return "", fmt.Errorf("failed to generate OTP: %w", err)
	}

	// Convert to a 6 digit number
	num := int(bytes[0]<<16) | int(bytes[1])<<8 | int(bytes[2])
	otp := num % 1_000_000 // Modulo to get 6 digits

	return fmt.Sprintf("%06d", otp), nil
}

// EncryptAES encryptes a plaintext array with AES-256-GCM
func EncryptAES(plaintext []byte, key []byte) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("failed to create GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("failed to generate nonce: %w", err)
	}

	ciphertext := gcm.Seal(nonce, nonce, plaintext, nil)
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

// DecryptAES decrypts AES-256-GCM ecnrypted data
func DecryptAES(ciphertext string, key []byte) ([]byte, error) {
	data, err := base64.StdEncoding.DecodeString(ciphertext)
	if err != nil {
		return nil, fmt.Errorf("failed to decode ciphertext")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	nonceSize := gcm.NonceSize()
	if len(data) < nonceSize {
		return nil, fmt.Errorf("ciphertext too short")
	}

	nonce, cipher := data[:nonceSize], data[nonceSize:]
	plaintext, err := gcm.Open(nil, nonce, cipher, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt: %w", err)
	}

	return plaintext, nil
}

// ConstantTimeCompare performs constant time string comparions
func ConstantTimeCompare(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
