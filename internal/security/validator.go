package security

import (
	"regexp"
	"strings"
)

var (
	// E.164 phone number format: +[country code][number]
	e164Regex  = regexp.MustCompile(`^\+[1-9]\d{1,14}$`)
	emailRegex = regexp.MustCompile(`^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$`)
)

// IsValidE164 validates E.164 phone format
func IsValidE164(phone string) bool {
	return e164Regex.MatchString(phone)
}

// IsValidEmail validates email format
func IsValidEmail(email string) bool {
	return emailRegex.MatchString(email)
}

// DetectCountryFromPhone extracts country code from E.164 phone
func DetectCountryFromPhone(phone string) string {
	if !strings.HasPrefix(phone, "+") {
		return "US" // Default
	}

	// Map common country codes
	countryMap := map[string]string{
		"+1":   "US",
		"+44":  "GB",
		"+234": "NG",
		"+91":  "IN",
		"+86":  "CN",
		"+81":  "JP",
		"+49":  "DE",
		"+33":  "FR",
		"+39":  "IT",
		"+34":  "ES",
	}

	// Check for multi-digit country codes first
	for i := 4; i >= 2; i-- {
		if len(phone) >= i {
			prefix := phone[:i]
			if country, ok := countryMap[prefix]; ok {
				return country
			}
		}
	}

	return "US" // Default fallback
}

// Helper functions used in repositories
func isValidE164(phone string) bool {
	return IsValidE164(phone)
}

func detectCountryFromPhone(phone string) string {
	return DetectCountryFromPhone(phone)
}
