package main

import (
	cryptorand "crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

func nowString() string {
	return time.Now().Format("2006-01-02 15:04:05")
}

func generateOTP() string {
	var buffer [4]byte
	if _, err := cryptorand.Read(buffer[:]); err != nil {
		return fmt.Sprintf("%06d", time.Now().UnixNano()%1000000)
	}

	value := int(buffer[0])<<24 | int(buffer[1])<<16 | int(buffer[2])<<8 | int(buffer[3])
	if value < 0 {
		value = -value
	}

	return fmt.Sprintf("%06d", value%1000000)
}

func normalizeEmail(value string) string {
	return strings.ToLower(strings.TrimSpace(value))
}

func normalizeUsername(value string) string {
	return strings.TrimSpace(value)
}

func passwordContainsEmail(password string, email string) bool {
	normalizedPassword := normalizeEmail(password)
	normalizedEmail := normalizeEmail(email)
	if normalizedPassword == "" || normalizedEmail == "" {
		return false
	}
	if strings.Contains(normalizedPassword, normalizedEmail) {
		return true
	}

	localPart := strings.Split(normalizedEmail, "@")[0]
	return len(localPart) >= 3 && strings.Contains(normalizedPassword, localPart)
}

func hashFile(path string) (string, error) {
	content, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}

	sum := sha256.Sum256(content)
	return hex.EncodeToString(sum[:]), nil
}

func fileNameFromPath(path string) string {
	return filepath.Base(path)
}

func normalizePath(path string) string {
	return strings.ToLower(filepath.Clean(path))
}

func isArchivePath(path string) bool {
	switch strings.ToLower(filepath.Ext(path)) {
	case ".zip", ".rar", ".7z":
		return true
	default:
		return false
	}
}

func parseAlertTime(value string) time.Time {
	parsed, err := time.ParseInLocation("2006-01-02 15:04:05", value, time.Local)
	if err != nil {
		return time.Time{}
	}
	return parsed
}

func formatOptionalTime(value time.Time) string {
	if value.IsZero() {
		return ""
	}
	return value.Format(time.RFC3339)
}

func isFilePaused(value string) bool {
	if value == "" {
		return false
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return false
	}
	return time.Now().Before(parsed)
}

func cloneState(state AppState) AppState {
	cloned := AppState{
		Users:          append([]User(nil), state.Users...),
		MonitoredFiles: append([]MonitoredFile(nil), state.MonitoredFiles...),
		Alerts:         append([]Alert(nil), state.Alerts...),
		OTPRecords:     append([]OTPRecord(nil), state.OTPRecords...),
	}

	if cloned.Users == nil {
		cloned.Users = []User{}
	}
	if cloned.MonitoredFiles == nil {
		cloned.MonitoredFiles = []MonitoredFile{}
	}
	if cloned.Alerts == nil {
		cloned.Alerts = []Alert{}
	}
	if cloned.OTPRecords == nil {
		cloned.OTPRecords = []OTPRecord{}
	}

	return cloned
}

func nextUserID(users []User) string {
	return strconv.Itoa(len(users) + 1)
}

func nextFileID(files []MonitoredFile) int {
	maxID := 0
	for _, file := range files {
		if file.ID > maxID {
			maxID = file.ID
		}
	}
	return maxID + 1
}

func nextAlertID(alerts []Alert) int {
	maxID := 0
	for _, alert := range alerts {
		if alert.ID > maxID {
			maxID = alert.ID
		}
	}
	return maxID + 1
}

func nextOTPID(records []OTPRecord) int {
	maxID := 0
	for _, record := range records {
		if record.ID > maxID {
			maxID = record.ID
		}
	}
	return maxID + 1
}

func toSafeUser(user User) SafeUser {
	id := ""
	if !user.ID.IsZero() {
		id = user.ID.Hex()
	}

	return SafeUser{
		ID:       id,
		Username: user.Username,
		Email:    user.Email,
	}
}

func sortAlertsNewestFirst(alerts []Alert) {
	sort.Slice(alerts, func(i, j int) bool {
		return alerts[i].ID > alerts[j].ID
	})
}

func recentAlerts(alerts []Alert, limit int) []Alert {
	copied := append([]Alert{}, alerts...)
	sortAlertsNewestFirst(copied)
	if len(copied) > limit {
		copied = copied[:limit]
	}
	return copied
}
