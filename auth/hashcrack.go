package auth

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"strings"
	"time"
)

// HashCracker talks to an external hashcat/john control socket. The protocol is
// one JSON object per line:
//
//	{"hash":"...","algorithm":"..."}\n -> {"plaintext":"...","found":true}\n
//
// An empty Addr makes Crack return ErrNotConfigured; no cracking happens
// locally.
type HashCracker struct {
	Addr    string
	Timeout time.Duration
}

// ErrNotConfigured is returned when no cracking socket is configured.
var ErrNotConfigured = errors.New("auth: hash cracker socket not configured")

type crackRequest struct {
	Hash      string `json:"hash"`
	Algorithm string `json:"algorithm,omitempty"`
}

type crackResponse struct {
	Plaintext string `json:"plaintext"`
	Found     bool   `json:"found"`
	Error     string `json:"error,omitempty"`
}

// Crack submits one hash and returns the recovered plaintext.
func (h *HashCracker) Crack(ctx context.Context, hash, algorithm string) (string, error) {
	if h == nil || strings.TrimSpace(h.Addr) == "" {
		return "", ErrNotConfigured
	}
	timeout := h.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", h.Addr)
	if err != nil {
		return "", fmt.Errorf("auth: hash cracker dial: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	req, _ := json.Marshal(crackRequest{Hash: hash, Algorithm: algorithm})
	if _, err := conn.Write(append(req, '\n')); err != nil {
		return "", fmt.Errorf("auth: hash cracker write: %w", err)
	}
	line, err := bufio.NewReader(conn).ReadBytes('\n')
	if err != nil {
		return "", fmt.Errorf("auth: hash cracker read: %w", err)
	}
	var resp crackResponse
	if err := json.Unmarshal(line, &resp); err != nil {
		return "", fmt.Errorf("auth: hash cracker response: %w", err)
	}
	if resp.Error != "" {
		return "", errors.New("auth: hash cracker: " + resp.Error)
	}
	if !resp.Found {
		return "", errors.New("auth: hash not cracked")
	}
	return resp.Plaintext, nil
}
