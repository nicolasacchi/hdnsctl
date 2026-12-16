package hcloud

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/nicolasacchi/hdnsctl/internal/redact"
)

// DefaultEndpoint is the Hetzner Cloud API base URL (spec "servers").
const DefaultEndpoint = "https://api.hetzner.cloud/v1"

// MaxPerPage is the spec maximum for per_page on the zone list endpoints:
// "The default value is 25 and the maximum is 50, unless otherwise
// specified in the documentation."
const MaxPerPage = 50

const maxBody = 32 << 20

// Client talks to the DNS endpoints of the Hetzner Cloud API.
type Client struct {
	endpoint   string
	token      string
	httpClient *http.Client
	logger     *slog.Logger
	debug      io.Writer
	userAgent  string
	readOnly   bool

	maxRetries      int
	maxRateWait     time.Duration
	pollInterval    time.Duration
	pollMaxInterval time.Duration
	pollTimeout     time.Duration

	sleep func(context.Context, time.Duration) error
	now   func() time.Time
}

// Option configures a Client.
type Option func(*Client)

// WithEndpoint overrides the API base URL.
func WithEndpoint(u string) Option {
	return func(c *Client) {
		if u != "" {
			c.endpoint = strings.TrimRight(u, "/")
		}
	}
}

// WithHTTPClient sets the HTTP client.
func WithHTTPClient(h *http.Client) Option { return func(c *Client) { c.httpClient = h } }

// WithLogger sets the logger.
func WithLogger(l *slog.Logger) Option { return func(c *Client) { c.logger = l } }

// WithDebug dumps every request and response (Authorization redacted) to w.
func WithDebug(w io.Writer) Option { return func(c *Client) { c.debug = w } }

// WithUserAgent sets the User-Agent header.
func WithUserAgent(ua string) Option { return func(c *Client) { c.userAgent = ua } }

// WithReadOnly makes the client refuse every non-GET request before it is
// sent. Used for --dry-run and plan as a last line of defence.
func WithReadOnly(ro bool) Option { return func(c *Client) { c.readOnly = ro } }

// WithRetry sets how many times idempotent GETs are retried on 429/502/503/504
// and the upper bound of a single rate-limit wait.
func WithRetry(maxRetries int, maxRateWait time.Duration) Option {
	return func(c *Client) {
		c.maxRetries = maxRetries
		c.maxRateWait = maxRateWait
	}
}

// WithActionPolling configures WaitForAction.
func WithActionPolling(interval, maxInterval, timeout time.Duration) Option {
	return func(c *Client) {
		if interval > 0 {
			c.pollInterval = interval
		}
		if maxInterval > 0 {
			c.pollMaxInterval = maxInterval
		}
		if timeout > 0 {
			c.pollTimeout = timeout
		}
	}
}

// WithSleep replaces the sleep function (tests).
func WithSleep(f func(context.Context, time.Duration) error) Option {
	return func(c *Client) { c.sleep = f }
}

// WithClock replaces the clock (tests).
func WithClock(now func() time.Time) Option { return func(c *Client) { c.now = now } }

// New creates a client. The token is only ever placed in the Authorization
// header; it is never logged or included in errors.
func New(token string, opts ...Option) *Client {
	c := &Client{
		endpoint:        DefaultEndpoint,
		token:           token,
		httpClient:      &http.Client{Timeout: 60 * time.Second},
		logger:          slog.New(slog.NewTextHandler(io.Discard, nil)),
		userAgent:       "hdnsctl",
		maxRetries:      3,
		maxRateWait:     60 * time.Second,
		pollInterval:    500 * time.Millisecond,
		pollMaxInterval: 5 * time.Second,
		pollTimeout:     5 * time.Minute,
		sleep:           sleepCtx,
		now:             time.Now,
	}
	for _, o := range opts {
		o(c)
	}
	return c
}

// ReadOnly reports whether the client refuses mutating requests.
func (c *Client) ReadOnly() bool { return c.readOnly }

// Endpoint returns the API base URL.
func (c *Client) Endpoint() string { return c.endpoint }

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// seg escapes one path segment.
func seg(s string) string { return url.PathEscape(s) }

func (c *Client) do(ctx context.Context, method, path string, query url.Values, body, out any) error {
	if c.readOnly && method != http.MethodGet {
		return &ReadOnlyError{Method: method, Path: path}
	}
	var payload []byte
	if body != nil {
		var err error
		payload, err = json.Marshal(body)
		if err != nil {
			return fmt.Errorf("encode request body: %w", err)
		}
	}
	u := c.endpoint + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}

	for attempt := 0; ; attempt++ {
		var rdr io.Reader
		if payload != nil {
			rdr = bytes.NewReader(payload)
		}
		req, err := http.NewRequestWithContext(ctx, method, u, rdr)
		if err != nil {
			return fmt.Errorf("build request %s %s: %w", method, path, err)
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("Accept", "application/json")
		req.Header.Set("User-Agent", c.userAgent)
		if payload != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		c.dumpRequest(req, payload)
		c.logger.Debug("api request", "method", method, "path", path, "attempt", attempt+1)

		resp, err := c.httpClient.Do(req)
		if err != nil {
			// net/http errors carry the URL, never the headers.
			if method == http.MethodGet && attempt < c.maxRetries && ctx.Err() == nil {
				wait := backoff(attempt)
				c.logger.Info("transient network error, retrying", "path", path, "wait", wait, "error", err)
				if serr := c.sleep(ctx, wait); serr != nil {
					return fmt.Errorf("%s %s: %w", method, path, err)
				}
				continue
			}
			return fmt.Errorf("%s %s: %w", method, path, err)
		}
		data, rerr := io.ReadAll(io.LimitReader(resp.Body, maxBody))
		resp.Body.Close()
		c.dumpResponse(resp, data)
		if rerr != nil {
			return fmt.Errorf("read response %s %s: %w", method, path, rerr)
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			if out != nil && len(bytes.TrimSpace(data)) > 0 {
				if err := json.Unmarshal(data, out); err != nil {
					return fmt.Errorf("decode response %s %s: %w", method, path, err)
				}
			}
			return nil
		}

		apiErr := parseAPIError(resp, data, method, path)
		if method == http.MethodGet && attempt < c.maxRetries && retryableStatus(resp.StatusCode) {
			wait := c.retryWait(resp, attempt)
			c.logger.Warn("retrying GET", "path", path, "status", resp.StatusCode, "wait", wait.String())
			if err := c.sleep(ctx, wait); err != nil {
				return apiErr
			}
			continue
		}
		return apiErr
	}
}

func retryableStatus(code int) bool {
	switch code {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	}
	return false
}

func backoff(attempt int) time.Duration {
	d := time.Second << attempt
	if d > 10*time.Second {
		d = 10 * time.Second
	}
	return d
}

// retryWait computes the wait before retrying a GET. For 429 it honours
// RateLimit-Reset ("a UNIX timestamp of the point in time when your rate
// limit will have recovered"), bounded by maxRateWait: the spec also says
// remaining requests increase gradually (1 per second at 3600/h), so a
// bounded wait is enough to get a request through.
func (c *Client) retryWait(resp *http.Response, attempt int) time.Duration {
	if resp.StatusCode == http.StatusTooManyRequests {
		if reset, ok := parseReset(resp.Header.Get("RateLimit-Reset")); ok {
			d := reset.Sub(c.now())
			if d < time.Second {
				d = time.Second
			}
			if d > c.maxRateWait {
				d = c.maxRateWait
			}
			return d
		}
	}
	d := backoff(attempt)
	if d > c.maxRateWait && c.maxRateWait > 0 {
		d = c.maxRateWait
	}
	return d
}

func parseReset(v string) (time.Time, bool) {
	if v == "" {
		return time.Time{}, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64)
	if err != nil || n <= 0 {
		return time.Time{}, false
	}
	return time.Unix(n, 0), true
}

func parseAPIError(resp *http.Response, data []byte, method, path string) *APIError {
	e := &APIError{StatusCode: resp.StatusCode, Method: method, Path: path}
	if t, ok := parseReset(resp.Header.Get("RateLimit-Reset")); ok {
		e.RateLimitReset = t
	}
	var eb errorBody
	if json.Unmarshal(data, &eb) == nil && eb.Error.Code != "" {
		e.Code = eb.Error.Code
		e.Message = eb.Error.Message
		e.Details = eb.Error.Details
		return e
	}
	e.Message = http.StatusText(resp.StatusCode)
	return e
}

func (c *Client) dumpRequest(req *http.Request, payload []byte) {
	if c.debug == nil {
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "> %s %s\n", req.Method, req.URL.String())
	writeHeaders(&b, "> ", redact.Header(req.Header))
	if len(payload) > 0 {
		fmt.Fprintf(&b, "> %s\n", truncate(payload))
	}
	io.WriteString(c.debug, c.scrub(b.String()))
}

// scrub removes the raw token from s. Defence in depth: the token should
// never be in a URL or body, but debug output must not leak it even then.
func (c *Client) scrub(s string) string {
	if c.token == "" {
		return s
	}
	return strings.ReplaceAll(s, c.token, redact.Placeholder)
}

func (c *Client) dumpResponse(resp *http.Response, data []byte) {
	if c.debug == nil {
		return
	}
	var b strings.Builder
	fmt.Fprintf(&b, "< %s\n", resp.Status)
	writeHeaders(&b, "< ", redact.Header(resp.Header))
	if len(data) > 0 {
		fmt.Fprintf(&b, "< %s\n", truncate(data))
	}
	io.WriteString(c.debug, c.scrub(b.String()))
}

func writeHeaders(b *strings.Builder, prefix string, h http.Header) {
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(b, "%s%s: %s\n", prefix, k, strings.Join(h[k], ", "))
	}
}

func truncate(p []byte) string {
	const max = 4096
	if len(p) > max {
		return string(p[:max]) + "...(truncated)"
	}
	return string(p)
}

// listAll fetches every page of a list endpoint. key is the root property
// holding the items (e.g. "zones", "rrsets").
func listAll[T any](ctx context.Context, c *Client, path string, query url.Values, key string) ([]T, error) {
	var all []T
	page := 1
	for i := 0; i < 100000; i++ {
		items, p, err := listPage[T](ctx, c, path, query, key, page, MaxPerPage)
		if err != nil {
			return nil, err
		}
		all = append(all, items...)
		if p == nil || p.NextPage == nil || *p.NextPage <= page {
			return all, nil
		}
		page = *p.NextPage
	}
	return nil, fmt.Errorf("list %s: too many pages", path)
}

func listPage[T any](ctx context.Context, c *Client, path string, query url.Values, key string, page, perPage int) ([]T, *Pagination, error) {
	q := url.Values{}
	for k, v := range query {
		q[k] = append([]string(nil), v...)
	}
	q.Set("page", strconv.Itoa(page))
	q.Set("per_page", strconv.Itoa(perPage))
	var raw map[string]json.RawMessage
	if err := c.do(ctx, http.MethodGet, path, q, nil, &raw); err != nil {
		return nil, nil, err
	}
	var items []T
	if r, ok := raw[key]; ok && string(r) != "null" {
		if err := json.Unmarshal(r, &items); err != nil {
			return nil, nil, fmt.Errorf("decode %s: %w", key, err)
		}
	}
	var meta Meta
	if r, ok := raw["meta"]; ok {
		if err := json.Unmarshal(r, &meta); err != nil {
			return nil, nil, fmt.Errorf("decode meta: %w", err)
		}
	}
	return items, meta.Pagination, nil
}
