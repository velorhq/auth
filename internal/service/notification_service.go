package service

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/google/uuid"
	amqp "github.com/rabbitmq/amqp091-go"
	"github.com/velorhq/auth/internal/config"
)

type NotificationService struct {
	conn    *amqp.Connection
	channel *amqp.Channel
	queue   string
}

type NotificationMessage struct {
	Type      string                 `json:"type"` // "sms", "email"
	Recipient string                 `json:"recipient"`
	Subject   string                 `json:"subject,omitempty"`
	Body      string                 `json:"body"`
	Data      map[string]interface{} `json:"data,omitempty"`
}

func NewNotificationService(cfg config.RabbitMQConfig) *NotificationService {
	conn, err := amqp.Dial(cfg.URL)
	if err != nil {
		panic(fmt.Sprintf("Failed to connect to RabbitMQ: %v", err))
	}

	channel, err := conn.Channel()
	if err != nil {
		panic(fmt.Sprintf("Failed to open channel: %v", err))
	}

	// Declare queue
	_, err = channel.QueueDeclare(
		cfg.QueueName, // name
		true,          // durable
		false,         // delete when unused
		false,         // exclusive
		false,         // no-wait
		nil,           // arguments
	)
	if err != nil {
		panic(fmt.Sprintf("Failed to declare queue: %v", err))
	}

	return &NotificationService{
		conn:    conn,
		channel: channel,
		queue:   cfg.QueueName,
	}
}

// SendOTPSMS sends an OTP via SMS
func (s *NotificationService) SendOTPSMS(ctx context.Context, phone, code string) error {
	message := NotificationMessage{
		Type:      "sms",
		Recipient: phone,
		Body:      fmt.Sprintf("Your verification code is: %s. Valid for 5 minutes.", code),
		Data: map[string]interface{}{
			"code":    code,
			"type":    "otp",
			"expires": "5m",
		},
	}

	return s.publish(ctx, message)
}

// SendEmailVerification sends an email verification link
func (s *NotificationService) SendEmailVerification(ctx context.Context, email string, userID uuid.UUID) error {
	token := uuid.New().String() // Generate verification token

	message := NotificationMessage{
		Type:      "email",
		Recipient: email,
		Subject:   "Verify Your Email Address",
		Body:      fmt.Sprintf("Click here to verify your email: https://yourapp.com/verify?token=%s", token),
		Data: map[string]interface{}{
			"user_id": userID.String(),
			"token":   token,
			"type":    "email_verification",
		},
	}

	return s.publish(ctx, message)
}

// SendPasswordResetEmail sends a password reset email
func (s *NotificationService) SendPasswordResetEmail(ctx context.Context, email, code string) error {
	message := NotificationMessage{
		Type:      "email",
		Recipient: email,
		Subject:   "Password Reset Request",
		Body:      fmt.Sprintf("Your password reset code is: %s. Valid for 5 minutes.", code),
		Data: map[string]interface{}{
			"code": code,
			"type": "password_reset",
		},
	}

	return s.publish(ctx, message)
}

func (s *NotificationService) publish(ctx context.Context, message NotificationMessage) error {
	body, err := json.Marshal(message)
	if err != nil {
		return fmt.Errorf("failed to marshal message: %w", err)
	}

	err = s.channel.Publish(
		"",      // exchange
		s.queue, // routing key
		false,   // mandatory
		false,   // immediate
		amqp.Publishing{
			ContentType:  "application/json",
			Body:         body,
			DeliveryMode: amqp.Persistent,
		},
	)

	if err != nil {
		return fmt.Errorf("failed to publish message: %w", err)
	}

	return nil
}

func (s *NotificationService) Close() {
	if s.channel != nil {
		s.channel.Close()
	}
	if s.conn != nil {
		s.conn.Close()
	}
}
