package repository

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net/smtp"
	"strings"
	"testing"
)

func testLogger() *slog.Logger {
	return slog.New(slog.NewTextHandler(io.Discard, nil))
}

func TestNewSMTPEmailSenderValidationAndDefaults(t *testing.T) {
	if _, err := NewSMTPEmailSender(SMTPConfig{}, testLogger()); err == nil {
		t.Fatal("expected error when SMTP host is empty")
	}

	if _, err := NewSMTPEmailSender(SMTPConfig{
		Host: "smtp.gmail.com",
		From: "not-an-address <@@@",
	}, testLogger()); err == nil {
		t.Fatal("expected error for invalid From address")
	}

	sender, err := NewSMTPEmailSender(SMTPConfig{
		Host: "smtp.gmail.com",
	}, testLogger())
	if err != nil {
		t.Fatalf("NewSMTPEmailSender() error = %v", err)
	}
	if sender.port != 587 {
		t.Errorf("port = %d, want 587", sender.port)
	}
	if sender.fromHeader != "Crochetee <noreply@ahmadfaisal.dev>" {
		t.Errorf("fromHeader = %q, want %q", sender.fromHeader, "Crochetee <noreply@ahmadfaisal.dev>")
	}
	if sender.fromAddress != "noreply@ahmadfaisal.dev" {
		t.Errorf("fromAddress = %q, want %q", sender.fromAddress, "noreply@ahmadfaisal.dev")
	}
	if sender.frontendURL != "http://localhost:5173" {
		t.Errorf("frontendURL = %q, want %q", sender.frontendURL, "http://localhost:5173")
	}
}

func TestSMTPEmailSenderSendVerificationEmail(t *testing.T) {
	sender, err := NewSMTPEmailSender(SMTPConfig{
		Host:        "smtp.gmail.com",
		Port:        587,
		User:        "ahmad@gmail.com",
		Password:    "app-password",
		From:        "Crochetee <noreply@ahmadfaisal.dev>",
		FrontendURL: "https://crochetee.ahmadfaisal.dev/",
	}, testLogger())
	if err != nil {
		t.Fatalf("NewSMTPEmailSender() error = %v", err)
	}

	var gotAddr string
	var gotAuth smtp.Auth
	var gotFrom string
	var gotTo []string
	var gotMsg string

	sender.sendMail = func(addr string, a smtp.Auth, from string, to []string, msg []byte) error {
		gotAddr = addr
		gotAuth = a
		gotFrom = from
		gotTo = to
		gotMsg = string(msg)
		return nil
	}

	err = sender.SendVerificationEmail(context.Background(), "stitcher@example.com", "bunny\r\n", "tok-123")
	if err != nil {
		t.Fatalf("SendVerificationEmail() error = %v", err)
	}

	if gotAddr != "smtp.gmail.com:587" {
		t.Errorf("addr = %q, want %q", gotAddr, "smtp.gmail.com:587")
	}
	if gotAuth == nil {
		t.Fatal("expected non-nil smtp.Auth when user/password provided")
	}
	if gotFrom != "noreply@ahmadfaisal.dev" {
		t.Errorf("envelope from = %q, want %q", gotFrom, "noreply@ahmadfaisal.dev")
	}
	if len(gotTo) != 1 || gotTo[0] != "stitcher@example.com" {
		t.Errorf("to = %v, want [stitcher@example.com]", gotTo)
	}
	for _, wantSubstr := range []string{
		"From: Crochetee <noreply@ahmadfaisal.dev>\r\n",
		"To: stitcher@example.com\r\n",
		"Subject: Verify your Crochetee email\r\n",
		"Hi bunny,\r\n",
		"https://crochetee.ahmadfaisal.dev/verify-email?token=tok-123",
		"tok-123",
	} {
		if !strings.Contains(gotMsg, wantSubstr) {
			t.Errorf("message missing %q;\nfull message:\n%s", wantSubstr, gotMsg)
		}
	}
}

func TestSMTPEmailSenderSendPasswordResetEmailAndErrors(t *testing.T) {
	sender, err := NewSMTPEmailSender(SMTPConfig{
		Host:        "localhost",
		Port:        1025,
		From:        "Crochetee <noreply@ahmadfaisal.dev>",
		FrontendURL: "https://crochetee.ahmadfaisal.dev",
	}, testLogger())
	if err != nil {
		t.Fatalf("NewSMTPEmailSender() error = %v", err)
	}

	var gotAuth smtp.Auth
	var gotMsg string
	sender.sendMail = func(addr string, a smtp.Auth, from string, to []string, msg []byte) error {
		gotAuth = a
		gotMsg = string(msg)
		return nil
	}

	if err := sender.SendPasswordResetEmail(context.Background(), "stitcher@example.com", "", "reset-456"); err != nil {
		t.Fatalf("SendPasswordResetEmail() error = %v", err)
	}
	if gotAuth != nil {
		t.Errorf("expected nil smtp.Auth when user/password empty")
	}
	if !strings.Contains(gotMsg, "Hi there,\r\n") {
		t.Errorf("expected fallback greeting when username empty;\n%s", gotMsg)
	}
	if !strings.Contains(gotMsg, "https://crochetee.ahmadfaisal.dev/reset-password?token=reset-456") {
		t.Errorf("expected reset URL;\n%s", gotMsg)
	}

	sender.sendMail = func(addr string, a smtp.Auth, from string, to []string, msg []byte) error {
		return errors.New("dial tcp: connection refused")
	}
	if err := sender.SendVerificationEmail(context.Background(), "stitcher@example.com", "bunny", "tok"); err == nil {
		t.Fatal("expected error when smtp.SendMail fails")
	}
	if err := sender.SendPasswordResetEmail(context.Background(), "bad@@@", "bunny", "tok"); err == nil {
		t.Fatal("expected error for invalid recipient address")
	}
}
