// Package detector is the HTTP client for the Python ML detector service.
package detector

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/Hemanth-UF-CS/agent-shield/gateway/internal/breaker"
)

type Result struct {
	Label     string             `json:"label"`
	Score     float64            `json:"score"`
	Malicious bool               `json:"malicious"`
	Probs     map[string]float64 `json:"probs"`
	Windows   int                `json:"windows"`
}

type response struct {
	Model     string   `json:"model"`
	Threshold float64  `json:"threshold"`
	Results   []Result `json:"results"`
}

// Classifier is what the inspection engine needs from a detector.
type Classifier interface {
	Classify(ctx context.Context, texts []string) ([]Result, float64, error)
}

type Client struct {
	url     string
	http    *http.Client
	timeout time.Duration
	breaker *breaker.Breaker
}

func New(baseURL string, timeout time.Duration, br *breaker.Breaker) *Client {
	tr := &http.Transport{
		DialContext:         (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext,
		MaxIdleConns:        256,
		MaxIdleConnsPerHost: 256,
		IdleConnTimeout:     90 * time.Second,
	}
	return &Client{url: baseURL + "/v1/classify", http: &http.Client{Transport: tr}, timeout: timeout, breaker: br}
}

var ErrBadResponse = errors.New("detector: malformed response")

// Classify returns one result per text and the detector's calibrated
// threshold. Timeouts, transport errors, non-200 responses and an open
// breaker are all errors; the caller decides whether that blocks.
func (c *Client) Classify(ctx context.Context, texts []string) ([]Result, float64, error) {
	if len(texts) == 0 {
		return nil, 0, nil
	}
	if c.breaker != nil {
		if err := c.breaker.Allow(); err != nil {
			return nil, 0, err
		}
	}
	res, thr, err := c.do(ctx, texts)
	if c.breaker != nil {
		c.breaker.Record(err == nil)
	}
	return res, thr, err
}

func (c *Client) do(ctx context.Context, texts []string) ([]Result, float64, error) {
	ctx, cancel := context.WithTimeout(ctx, c.timeout)
	defer cancel()
	body, _ := json.Marshal(map[string]any{"texts": texts})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.url, bytes.NewReader(body))
	if err != nil {
		return nil, 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, 0, fmt.Errorf("detector: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, 0, fmt.Errorf("detector: status %d", resp.StatusCode)
	}
	var out response
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&out); err != nil {
		return nil, 0, fmt.Errorf("%w: %w", ErrBadResponse, err)
	}
	if len(out.Results) != len(texts) {
		return nil, 0, fmt.Errorf("%w: %d results for %d texts", ErrBadResponse, len(out.Results), len(texts))
	}
	return out.Results, out.Threshold, nil
}
