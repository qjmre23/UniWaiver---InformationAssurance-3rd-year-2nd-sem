package main

import (
	"context"
	"errors"
	"fmt"
	"time"

	"go.mongodb.org/mongo-driver/bson"
	"go.mongodb.org/mongo-driver/mongo"
	"go.mongodb.org/mongo-driver/mongo/options"
	"golang.org/x/crypto/bcrypt"
)

const (
	otpPurposePasswordReset   = "password_reset"
	otpPurposeAccountDelete   = "account_delete"
	otpPurposeMonitoringPause = "monitoring_pause"
)

// Register creates a user with a bcrypt password hash.
func (a *App) Register(username string, email string, password string, pin string) APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	username = normalizeUsername(username)
	email = normalizeEmail(email)

	if username == "" || email == "" || password == "" || pin == "" {
		return APIResponse{Success: false, Message: "Username, email, password, and PIN are required."}
	}
	if passwordContainsEmail(password, email) {
		return APIResponse{Success: false, Message: "Password cannot contain your email address."}
	}

	if len(password) < 4 {
		return APIResponse{Success: false, Message: "Password must be at least 4 characters long."}
	}

	if len(pin) != 6 {
		return APIResponse{Success: false, Message: "PIN must be exactly 6 digits."}
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)
	if err != nil {
		return APIResponse{Success: false, Message: "Unable to secure the password right now."}
	}

	pinHash, err := bcrypt.GenerateFromPassword([]byte(pin), bcrypt.DefaultCost)
	if err != nil {
		return APIResponse{Success: false, Message: "Unable to secure the PIN right now."}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var existing User
	err = userCollection.FindOne(ctx, bson.M{"$or": []bson.M{{"username": username}, {"email": email}}}).Decode(&existing)
	if err == nil {
		return APIResponse{Success: false, Message: "Username or email already exists."}
	}

	timestamp := nowString()
	newUser := bson.M{
		"username":     username,
		"email":        email,
		"passwordHash": string(hash),
		"pinHash":      string(pinHash),
		"createdAt":    timestamp,
		"updatedAt":    timestamp,
	}

	_, err = userCollection.InsertOne(ctx, newUser)
	if err != nil {
		return APIResponse{Success: false, Message: "Database error during registration."}
	}

	return APIResponse{Success: true, Message: "Account created successfully."}
}

// Login validates a user against the stored bcrypt password hash.
func (a *App) Login(username string, password string) APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	username = normalizeUsername(username)
	if username == "" || password == "" {
		return APIResponse{Success: false, Message: "Username and password are required."}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var user User
	err := userCollection.FindOne(ctx, bson.M{"username": username}).Decode(&user)
	if err != nil {
		if err == mongo.ErrNoDocuments {
			return APIResponse{Success: false, Message: "Invalid username or password."}
		}
		return APIResponse{Success: false, Message: "Database error."}
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PasswordHash), []byte(password)); err != nil {
		return APIResponse{Success: false, Message: "Invalid username or password."}
	}

	a.currentUser = toSafeUser(user)

	return APIResponse{
		Success: true,
		Message: "Login successful.",
		Data: map[string]interface{}{
			"user": toSafeUser(user),
		},
	}
}

// VerifyPIN validates the 6-digit PIN for session resumption.
func (a *App) VerifyPIN(username string, pin string) APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	username = normalizeUsername(username)
	if username == "" || pin == "" {
		return APIResponse{Success: false, Message: "Username and PIN are required."}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	var user User
	err := userCollection.FindOne(ctx, bson.M{"username": username}).Decode(&user)
	if err != nil {
		return APIResponse{Success: false, Message: "User not found."}
	}

	if user.PINHash == "" {
		return APIResponse{Success: false, Message: "No PIN set. Please re-login."}
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.PINHash), []byte(pin)); err != nil {
		return APIResponse{Success: false, Message: "Invalid PIN."}
	}

	a.currentUser = toSafeUser(user)

	return APIResponse{
		Success: true,
		Message: "PIN verified.",
	}
}

// SendOTP generates a password-reset OTP, sends it to the user's email, and stores it for verification.
func (a *App) SendOTP(email string) APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.sendOTPForPurpose(email, otpPurposePasswordReset)
}

// RequestAccountDeletionOTP generates an account-deletion OTP and emails it to the user.
func (a *App) RequestAccountDeletionOTP(email string) APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.sendOTPForPurpose(email, otpPurposeAccountDelete)
}

// RequestMonitoringPauseOTP generates an OTP to authorize a temporary monitoring pause.
func (a *App) RequestMonitoringPauseOTP(email string) APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.sendOTPForPurpose(email, otpPurposeMonitoringPause)
}

// VerifyOTP confirms the OTP exists, is unexpired, and unused.
func (a *App) VerifyOTP(email string, code string) APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	return a.verifyOTP(email, code, otpPurposePasswordReset, true)
}

func (a *App) verifyOTP(email string, code string, purpose string, markUsed bool) APIResponse {
	email = normalizeEmail(email)
	code = normalizeUsername(code)
	if email == "" || code == "" {
		return APIResponse{Success: false, Message: "Email and OTP are required."}
	}

	snapshot := a.store.Snapshot()
	for _, record := range snapshot.OTPRecords {
		if record.Email != email || record.Code != code || record.Purpose != purpose {
			continue
		}
		if record.Used {
			return APIResponse{Success: false, Message: "This OTP has already been used."}
		}

		expiresAt, err := time.Parse(time.RFC3339, record.ExpiresAt)
		if err != nil || time.Now().After(expiresAt) {
			return APIResponse{Success: false, Message: "This OTP has expired."}
		}

		if !markUsed {
			return APIResponse{Success: true, Message: "OTP verified successfully."}
		}

		updateErr := a.store.Update(func(state *AppState) error {
			for index := range state.OTPRecords {
				if state.OTPRecords[index].ID == record.ID {
					state.OTPRecords[index].Used = true
					return nil
				}
			}
			return errors.New("otp record not found")
		})
		if updateErr != nil {
			return APIResponse{Success: false, Message: "Unable to update OTP state."}
		}

		return APIResponse{Success: true, Message: "OTP verified successfully."}
	}

	return APIResponse{Success: false, Message: "Invalid OTP code."}
}

// ResetPassword verifies the OTP and stores a new bcrypt password hash.
func (a *App) ResetPassword(email string, code string, newPassword string) APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	email = normalizeEmail(email)
	if len(newPassword) < 4 {
		return APIResponse{Success: false, Message: "New password must be at least 4 characters long."}
	}
	if passwordContainsEmail(newPassword, email) {
		return APIResponse{Success: false, Message: "Password cannot contain your email address."}
	}

	otpResult := a.verifyOTP(email, code, otpPurposePasswordReset, true)
	if !otpResult.Success {
		return otpResult
	}

	passwordHash, err := bcrypt.GenerateFromPassword([]byte(newPassword), bcrypt.DefaultCost)
	if err != nil {
		return APIResponse{Success: false, Message: "Unable to secure the new password right now."}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	update := bson.M{
		"$set": bson.M{
			"passwordHash": string(passwordHash),
			"updatedAt":    nowString(),
		},
	}
	result, err := userCollection.UpdateOne(ctx, bson.M{"email": email}, update, options.Update().SetUpsert(false))
	if err != nil {
		return APIResponse{Success: false, Message: "Unable to update the password right now."}
	}
	if result.MatchedCount == 0 {
		return APIResponse{Success: false, Message: "No account found for that email."}
	}

	return APIResponse{Success: true, Message: "Password reset successfully."}
}

// DeleteAccount permanently deletes the current user's cloud account after OTP verification.
func (a *App) DeleteAccount(email string, code string) APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	email = normalizeEmail(email)
	if email == "" || code == "" {
		return APIResponse{Success: false, Message: "Email and deletion OTP are required."}
	}

	otpResult := a.verifyOTP(email, code, otpPurposeAccountDelete, true)
	if !otpResult.Success {
		return otpResult
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	result, err := userCollection.DeleteOne(ctx, bson.M{"email": email})
	if err != nil {
		return APIResponse{Success: false, Message: "Unable to delete the account right now."}
	}
	if result.DeletedCount == 0 {
		return APIResponse{Success: false, Message: "No account found for that email."}
	}

	_ = a.store.Update(func(state *AppState) error {
		filtered := state.OTPRecords[:0]
		for _, record := range state.OTPRecords {
			if record.Email != email {
				filtered = append(filtered, record)
			}
		}
		state.OTPRecords = filtered
		return nil
	})

	return APIResponse{Success: true, Message: "Your account has been permanently deleted."}
}

// PauseMonitoring temporarily disables monitoring for one file after OTP verification.
func (a *App) PauseMonitoring(email string, code string, fileID int, minutes int) APIResponse {
	a.mu.Lock()
	defer a.mu.Unlock()

	if minutes <= 0 {
		return APIResponse{Success: false, Message: "Pause duration must be greater than zero."}
	}

	otpResult := a.verifyOTP(email, code, otpPurposeMonitoringPause, true)
	if !otpResult.Success {
		return otpResult
	}

	pausedUntil := time.Now().Add(time.Duration(minutes) * time.Minute)
	updated := false
	_ = a.store.Update(func(state *AppState) error {
		for index := range state.MonitoredFiles {
			if state.MonitoredFiles[index].ID != fileID {
				continue
			}
			state.MonitoredFiles[index].PausedUntil = pausedUntil.Format(time.RFC3339)
			state.MonitoredFiles[index].UpdatedAt = nowString()
			updated = true
			return nil
		}
		return ErrNotFound("file")
	})
	if !updated {
		return APIResponse{Success: false, Message: "File not found."}
	}
	return APIResponse{
		Success: true,
		Message: fmt.Sprintf("Monitoring paused for %d minute(s).", minutes),
		Data: map[string]interface{}{
			"pausedUntil": pausedUntil.Format(time.RFC3339),
			"minutes":     minutes,
			"fileId":      fileID,
		},
	}
}

func (a *App) sendOTPForPurpose(email string, purpose string) APIResponse {
	email = normalizeEmail(email)
	if email == "" {
		return APIResponse{Success: false, Message: "Email is required."}
	}

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	err := userCollection.FindOne(ctx, bson.M{"email": email}).Err()
	if err != nil {
		if err == mongo.ErrNoDocuments {
			return APIResponse{Success: false, Message: "No account found for that email."}
		}
		return APIResponse{Success: false, Message: "Database error while preparing OTP."}
	}

	code := generateOTP()
	expiration := time.Now().Add(10 * time.Minute)

	err = a.store.Update(func(state *AppState) error {
		filtered := state.OTPRecords[:0]
		for _, record := range state.OTPRecords {
			if record.Email != email || record.Purpose != purpose {
				filtered = append(filtered, record)
			}
		}
		state.OTPRecords = filtered
		state.OTPRecords = append(state.OTPRecords, OTPRecord{
			ID:        nextOTPID(state.OTPRecords),
			Email:     email,
			Purpose:   purpose,
			Code:      code,
			ExpiresAt: expiration.Format(time.RFC3339),
			Used:      false,
			CreatedAt: nowString(),
		})
		return nil
	})
	if err != nil {
		return APIResponse{Success: false, Message: "Unable to generate OTP right now."}
	}

	var sendErr error
	switch purpose {
	case otpPurposeAccountDelete:
		sendErr = a.email.SendDeletionOTPEmail(email, code)
	default:
		sendErr = a.email.SendOTPEmail(email, code)
	}
	if sendErr != nil {
		fmt.Printf("[UnWaiver ERROR] Failed to send %s OTP email: %v\n", purpose, sendErr)
		return APIResponse{Success: false, Message: "Failed to send OTP email. Please try again later."}
	}

	return APIResponse{
		Success: true,
		Message: "OTP sent to your email. Check your inbox (and spam folder).",
		Data: map[string]interface{}{
			"email":     email,
			"purpose":   purpose,
			"expiresAt": expiration.Format(time.RFC3339),
		},
	}
}
