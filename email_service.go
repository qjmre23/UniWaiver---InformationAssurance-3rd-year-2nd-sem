package main

import (
	"fmt"
	"time"

	"github.com/go-mail/mail"
)

// EmailConfig holds the SMTP configuration
type EmailConfig struct {
	Username string
	Password string
	Host     string
	Port     int
}

// NewEmailConfig creates email configuration with your Gmail credentials
func NewEmailConfig() *EmailConfig {
	return &EmailConfig{
		Username: "johnthewebcoderfambal23@gmail.com",
		Password: "xtkufewhnzrnorli",
		Host:     "smtp.gmail.com",
		Port:     587,
	}
}

// EmailService handles sending emails
type EmailService struct {
	config *EmailConfig
}

// NewEmailService creates a new email service
func NewEmailService() *EmailService {
	return &EmailService{
		config: NewEmailConfig(),
	}
}

// SendOTPEmail sends an OTP email to the user
func (e *EmailService) SendOTPEmail(toEmail string, otpCode string) error {
	msg := mail.NewMessage()
	msg.SetHeader("From", e.config.Username)
	msg.SetHeader("To", toEmail)
	msg.SetHeader("Subject", "Your UnWaiver Password Reset Code")

	body := fmt.Sprintf(`Your verification code for UnWaiver password reset is:

%s

This code expires in 10 minutes.

If you didn't request this, please ignore this email.

- UnWaiver Team`, otpCode)

	msg.SetBody("text/plain", body)

	dialer := mail.NewDialer(e.config.Host, e.config.Port, e.config.Username, e.config.Password)
	dialer.Timeout = 30 * time.Second

	if err := dialer.DialAndSend(msg); err != nil {
		return fmt.Errorf("failed to send email: %w", err)
	}

	return nil
}

// SendDeletionOTPEmail sends a detailed account-deletion OTP email.
func (e *EmailService) SendDeletionOTPEmail(toEmail string, otpCode string) error {
	msg := mail.NewMessage()
	msg.SetHeader("From", e.config.Username)
	msg.SetHeader("To", toEmail)
	msg.SetHeader("Subject", "UnWaiver Account Deletion Verification Code")

	body := fmt.Sprintf(`We received a request to permanently delete your UnWaiver account.

Your account deletion verification code is:

%s

This code expires in 10 minutes.

What happens if you complete this request:
- Your account record stored in our Railway MongoDB database will be permanently deleted.
- Your saved login credentials and PIN hash associated with this email address will be removed.

What we do not store remotely:
- We do not store your raw file contents in Railway MongoDB.
- We do not store the actual documents you monitor through UnWaiver in our cloud database.

If you did not request this deletion:
- Do not share this code with anyone.
- Ignore this email and your account will remain unchanged.
- Consider changing your password if you believe your account access is at risk.

- UnWaiver Security Team`, otpCode)

	msg.SetBody("text/plain", body)

	dialer := mail.NewDialer(e.config.Host, e.config.Port, e.config.Username, e.config.Password)
	dialer.Timeout = 30 * time.Second

	if err := dialer.DialAndSend(msg); err != nil {
		return fmt.Errorf("failed to send account deletion email: %w", err)
	}

	return nil
}

// SendAlertEmail sends a detailed monitoring alert email.
func (e *EmailService) SendAlertEmail(toEmail string, alert Alert) error {
	msg := mail.NewMessage()
	msg.SetHeader("From", e.config.Username)
	msg.SetHeader("To", toEmail)
	msg.SetHeader("Subject", fmt.Sprintf("UnWaiver Alert: %s", alert.EventType))

	body := fmt.Sprintf(`UnWaiver detected a monitored file event.

Event Type: %s
File Name: %s
Source Path: %s
Destination Path: %s
Status: %s
Detected At: %s

Details:
%s

If you did not expect this activity, review the file immediately and verify the path inside UnWaiver.

- UnWaiver Monitoring Service`,
		alert.EventType,
		alert.FileName,
		alert.FilePath,
		alert.DestinationPath,
		alert.Status,
		alert.Timestamp,
		alert.Details,
	)

	msg.SetBody("text/plain", body)

	dialer := mail.NewDialer(e.config.Host, e.config.Port, e.config.Username, e.config.Password)
	dialer.Timeout = 30 * time.Second

	if err := dialer.DialAndSend(msg); err != nil {
		return fmt.Errorf("failed to send alert email: %w", err)
	}

	return nil
}
