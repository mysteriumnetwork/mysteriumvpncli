// Package client provides the shared JSON HTTP client used by CLI commands.
package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	defaultMaxRetries = 3
	defaultRetryDelay = 100 * time.Millisecond
	// A rate limit lets the next request through after seconds, not milliseconds.
	defaultRateLimitDelay = time.Second
	// After a longer wait than this the user should decide whether to try again.
	maxRateLimitDelay = 10 * time.Second
	// Location catalogues include translations and can exceed 1 MiB.
	maxResponseBodySize = 16 << 20
)

// APIError describes a non-successful response from the API.
type APIError struct {
	StatusCode int    `json:"-"`
	Message    string `json:"message"`
	Details    any    `json:"details,omitempty"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("api request failed with status %d: %s", e.StatusCode, e.Message)
}

// Client sends JSON requests to an API endpoint.
type Client struct {
	BaseURL    string
	HTTPClient *http.Client
	Debug      bool
	Logger     *log.Logger

	domainRouting

	mu             sync.RWMutex
	token          string
	onUnauthorized func(context.Context) (string, error)
	maxRetries     int
	retryDelay     time.Duration
	rateLimitDelay time.Duration
}

// New creates a Client configured with the supplied base URL and timeout.
func New(baseURL string, timeout time.Duration, debug bool) (*Client, error) {
	baseURL = strings.TrimRight(baseURL, "/")
	parsedURL, err := url.Parse(baseURL)
	if err != nil || parsedURL.Scheme == "" || parsedURL.Host == "" {
		return nil, fmt.Errorf("invalid API base URL %q", baseURL)
	}
	if parsedURL.Scheme != "http" && parsedURL.Scheme != "https" {
		return nil, fmt.Errorf("invalid API base URL scheme %q", parsedURL.Scheme)
	}
	if timeout <= 0 {
		return nil, errors.New("http client timeout must be positive")
	}

	return &Client{
		BaseURL:    baseURL,
		HTTPClient: &http.Client{Timeout: timeout, Transport: newTransport()},
		Debug:      debug,
		Logger:     log.Default(),
		maxRetries: defaultMaxRetries,
		retryDelay: defaultRetryDelay,

		rateLimitDelay: defaultRateLimitDelay,
	}, nil
}

// SetAccessToken sets the bearer token included in subsequent requests.
// Passing an empty token removes the Authorization header.
func (c *Client) SetAccessToken(token string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.token = strings.TrimSpace(token)
}

// SetToken is retained for callers that do not distinguish token types.
func (c *Client) SetToken(token string) {
	c.SetAccessToken(token)
}

// SetUnauthorizedHandler sets a callback that obtains a new bearer token after
// a 401 response. The original request is repeated once with the returned token.
func (c *Client) SetUnauthorizedHandler(handler func(context.Context) (string, error)) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.onUnauthorized = handler
}

// Get sends a GET request and decodes its JSON response into responseBody.
func (c *Client) Get(ctx context.Context, endpoint string, responseBody any) error {
	_, err := c.do(ctx, http.MethodGet, endpoint, nil, responseBody, false)
	return err
}

// Post sends a POST request with a JSON body and decodes its JSON response.
func (c *Client) Post(ctx context.Context, endpoint string, requestBody, responseBody any) error {
	_, err := c.do(ctx, http.MethodPost, endpoint, requestBody, responseBody, false)
	return err
}

// PostWithStatus sends a POST request and also returns its HTTP status code.
func (c *Client) PostWithStatus(ctx context.Context, endpoint string, requestBody, responseBody any) (int, error) {
	return c.do(ctx, http.MethodPost, endpoint, requestBody, responseBody, false)
}

// PostWithStatusDebug sends a POST request and, only when client debugging is
// enabled, logs its JSON payload and raw unsuccessful response body. Callers
// must not use this method for requests containing tokens or other secrets.
func (c *Client) PostWithStatusDebug(ctx context.Context, endpoint string, requestBody, responseBody any) (int, error) {
	return c.do(ctx, http.MethodPost, endpoint, requestBody, responseBody, true)
}

// Delete sends a DELETE request and decodes its JSON response into responseBody.
func (c *Client) Delete(ctx context.Context, endpoint string, responseBody any) error {
	_, err := c.do(ctx, http.MethodDelete, endpoint, nil, responseBody, false)
	return err
}

func (c *Client) do(ctx context.Context, method, endpoint string, requestBody, responseBody any, debugBody bool) (int, error) {
	requestURL, err := c.resolveURL(endpoint)
	if err != nil {
		return 0, err
	}

	var encodedBody []byte
	if requestBody != nil {
		encodedBody, err = json.Marshal(requestBody)
		if err != nil {
			return 0, fmt.Errorf("encode request body: %w", err)
		}
	}
	if debugBody && requestBody != nil {
		c.debugf("%s %s request body: %s", method, requestURL, encodedBody)
	}

	domains := c.newDomainAttempts(&requestURL)

	retryAttempt := 0
	requestAttempt := 0
	refreshed := false
	for {
		requestAttempt++
		request, err := http.NewRequestWithContext(ctx, method, requestURL, bytes.NewReader(encodedBody))
		if err != nil {
			return 0, fmt.Errorf("create request: %w", err)
		}
		request.Header.Set("Accept", "application/json")
		if requestBody != nil {
			request.Header.Set("Content-Type", "application/json")
		}
		if token := c.bearerToken(); token != "" {
			request.Header.Set("Authorization", "Bearer "+token)
		}

		c.debugf("%s %s (attempt %d)", method, requestURL, requestAttempt)
		response, err := c.HTTPClient.Do(request)
		if err != nil {
			c.debugf("%s %s failed: %v", method, requestURL, err)
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			domains.record(false)
			// With discovery, move on immediately instead of spending the
			// timeout budget repeatedly on an unreachable domain.
			if c.Discovery != nil {
				if domains.next(ctx) {
					retryAttempt = 0
					continue
				}
				return 0, fmt.Errorf("send request: %w", err)
			}
			if retryAttempt < c.maxRetries {
				if err := c.waitForRetry(ctx, c.retryDelay<<retryAttempt); err != nil {
					return 0, err
				}
				retryAttempt++
				continue
			}
			return 0, fmt.Errorf("send request: %w", err)
		}

		body, readErr := readResponseBody(response.Body)
		if readErr != nil {
			if ctx.Err() == nil {
				domains.record(false)
			}
			if domains.next(ctx) {
				retryAttempt = 0
				continue
			}
			return response.StatusCode, readErr
		}
		c.debugf("%s %s returned %s", method, requestURL, response.Status)
		if debugBody {
			c.debugf("%s %s response status: %d", method, requestURL, response.StatusCode)
			if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
				c.debugf("%s %s response body: %s", method, requestURL, body)
			}
		}

		if response.StatusCode == http.StatusUnauthorized && !refreshed {
			if handler := c.unauthorizedHandler(); handler != nil {
				token, err := handler(ctx)
				if err != nil {
					return response.StatusCode, fmt.Errorf("refresh authorization: %w", err)
				}
				if strings.TrimSpace(token) == "" {
					return response.StatusCode, errors.New("refresh authorization: empty auth token")
				}
				c.SetAccessToken(token)
				refreshed = true
				continue
			}
		}

		// An error from the API itself is its answer: the domain works, and any
		// other domain leads to the same API.
		answered := apiAnswered(body)
		unavailable := unavailableStatus(response.StatusCode) && !answered
		domains.record(!unavailable)
		if retryAttempt < c.maxRetries && shouldRetry(method, response.StatusCode, answered) {
			delay := c.retryDelay << retryAttempt
			if response.StatusCode == http.StatusTooManyRequests {
				delay = max(c.rateLimitDelay<<retryAttempt, retryAfter(response.Header))
			}
			if delay <= maxRateLimitDelay {
				if err := c.waitForRetry(ctx, delay); err != nil {
					return response.StatusCode, err
				}
				retryAttempt++
				continue
			}
		}
		if unavailable && domains.next(ctx) {
			retryAttempt = 0
			continue
		}
		if response.StatusCode < http.StatusOK || response.StatusCode >= http.StatusMultipleChoices {
			return response.StatusCode, newAPIError(response.StatusCode, body)
		}
		domains.remember()
		if responseBody == nil || len(body) == 0 {
			return response.StatusCode, nil
		}
		if err := json.Unmarshal(body, responseBody); err != nil {
			return response.StatusCode, fmt.Errorf("decode response body: %w", err)
		}
		return response.StatusCode, nil
	}
}

func (c *Client) resolveURL(endpoint string) (string, error) {
	requestURL, err := url.Parse(c.BaseURL + "/" + strings.TrimLeft(endpoint, "/"))
	if err != nil {
		return "", fmt.Errorf("resolve request URL: %w", err)
	}
	return requestURL.String(), nil
}

func (c *Client) bearerToken() string {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.token
}

func (c *Client) unauthorizedHandler() func(context.Context) (string, error) {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.onUnauthorized
}

func (c *Client) waitForRetry(ctx context.Context, delay time.Duration) error {
	c.debugf("retrying request in %s", delay)
	timer := time.NewTimer(delay)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (c *Client) debugf(format string, args ...any) {
	if c.Debug && c.Logger != nil {
		c.Logger.Printf("mystvpn: "+format, args...)
	}
}

func readResponseBody(body io.ReadCloser) ([]byte, error) {
	defer body.Close()

	data, err := io.ReadAll(io.LimitReader(body, maxResponseBodySize+1))
	if err != nil {
		return nil, fmt.Errorf("read response body: %w", err)
	}
	if len(data) > maxResponseBodySize {
		return nil, fmt.Errorf("response body exceeds %d MiB limit", maxResponseBodySize/(1<<20))
	}
	return data, nil
}

// shouldRetry reports whether the same request may succeed in a moment. A POST
// the API has answered with an error is not repeated: the API has already tried
// to do what was asked, and would most likely fail the same way again.
func shouldRetry(method string, statusCode int, answered bool) bool {
	if statusCode == http.StatusTooManyRequests {
		return true
	}
	return statusCode >= http.StatusInternalServerError && (!answered || method != http.MethodPost)
}

// apiAnswered tells an error of the API from one made on the way to it, such as
// a block page or a gateway error. Being JSON is not enough: the CDN in front of
// the API sends its own errors as JSON too.
func apiAnswered(body []byte) bool {
	var answer struct {
		Error struct {
			Code string `json:"code"`
		} `json:"error"`
	}
	return json.Unmarshal(body, &answer) == nil && answer.Error.Code != ""
}

// retryAfter returns the wait a response asks for, or zero if it asks for none.
func retryAfter(header http.Header) time.Duration {
	value := header.Get("Retry-After")
	if seconds, err := strconv.ParseUint(value, 10, 31); err == nil {
		return time.Duration(seconds) * time.Second
	}
	if at, err := http.ParseTime(value); err == nil {
		return max(time.Until(at), 0)
	}
	return 0
}

func newAPIError(statusCode int, body []byte) *APIError {
	apiErr := &APIError{StatusCode: statusCode}
	_ = json.Unmarshal(body, apiErr)
	if apiErr.Message == "" {
		switch {
		case statusCode == http.StatusUnauthorized:
			apiErr.Message = "unauthorized"
		case statusCode == http.StatusTooManyRequests:
			apiErr.Message = "too many requests"
		case statusCode >= http.StatusInternalServerError:
			apiErr.Message = "server error"
		default:
			apiErr.Message = strings.ToLower(http.StatusText(statusCode))
			if apiErr.Message == "" {
				apiErr.Message = "request failed"
			}
		}
	}
	return apiErr
}
