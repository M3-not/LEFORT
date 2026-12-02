package browser

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/url"
)

// CDPCaller sends one Chrome DevTools Protocol command. The shared browser's
// cdpConn.Call method satisfies it.
type CDPCaller interface {
	Call(ctx context.Context, sessionID, method string, params any) (json.RawMessage, error)
}

// CDPScreenshotter drives a page over CDP: navigate, then capture.
type CDPScreenshotter struct {
	Caller    CDPCaller
	SessionID string
}

// Capture navigates the session to url and returns the PNG bytes.
func (c *CDPScreenshotter) Capture(ctx context.Context, rawURL string, opts Options) ([]byte, error) {
	if c == nil || c.Caller == nil {
		return nil, fmt.Errorf("browser: no CDP caller configured")
	}
	if _, err := c.Caller.Call(ctx, c.SessionID, "Page.navigate", map[string]any{"url": rawURL}); err != nil {
		return nil, fmt.Errorf("browser: navigate: %w", err)
	}
	params := map[string]any{
		"format":                "png",
		"captureBeyondViewport": opts.FullPage,
	}
	raw, err := c.Caller.Call(ctx, c.SessionID, "Page.captureScreenshot", params)
	if err != nil {
		return nil, fmt.Errorf("browser: capture: %w", err)
	}
	var out struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("browser: decode capture: %w", err)
	}
	data, err := base64.StdEncoding.DecodeString(out.Data)
	if err != nil {
		return nil, fmt.Errorf("browser: decode screenshot data: %w", err)
	}
	return data, nil
}

func hostOf(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	return u.Hostname()
}
