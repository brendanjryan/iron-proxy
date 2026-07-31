package proxy

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/ironsh/iron-proxy/internal/transform"
)

// challengeRetryTransform mimics a challenge/response client (401/402 → add
// credential → retry): on a configured status it sets a header on the request
// and returns ActionRetry. bufferRequest controls whether TransformRequest
// reads (and therefore buffers) the request body, which the proxy requires
// for replaying non-empty bodies.
type challengeRetryTransform struct {
	challengeStatus int
	header          string
	value           string
	bufferRequest   bool
	alwaysRetry     bool // retry even if the credential header is already set

	reqCalls atomic.Int32
	resCalls atomic.Int32
}

func (c *challengeRetryTransform) Name() string { return "challenge-retry" }

func (c *challengeRetryTransform) TransformRequest(_ context.Context, _ *transform.TransformContext, req *http.Request) (*transform.TransformResult, error) {
	c.reqCalls.Add(1)
	if c.bufferRequest {
		if _, err := io.ReadAll(req.Body); err != nil {
			return nil, err
		}
	}
	return &transform.TransformResult{Action: transform.ActionContinue}, nil
}

func (c *challengeRetryTransform) TransformResponse(_ context.Context, _ *transform.TransformContext, req *http.Request, resp *http.Response) (*transform.TransformResult, error) {
	c.resCalls.Add(1)
	if resp.StatusCode != c.challengeStatus {
		return &transform.TransformResult{Action: transform.ActionContinue}, nil
	}
	if !c.alwaysRetry && req.Header.Get(c.header) != "" {
		return &transform.TransformResult{Action: transform.ActionContinue}, nil
	}
	req.Header.Set(c.header, c.value)
	return &transform.TransformResult{Action: transform.ActionRetry}, nil
}

func proxyClient(t *testing.T, proxyAddr string) *http.Client {
	t.Helper()
	proxyURL, err := url.Parse("http://" + proxyAddr)
	require.NoError(t, err)
	return &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)}}
}

func TestHTTPProxy_RetryAfterChallenge(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusPaymentRequired)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("paid content")) // test handler; client asserts the body
	}))
	defer upstream.Close()

	tr := &challengeRetryTransform{
		challengeStatus: http.StatusPaymentRequired,
		header:          "Authorization",
		value:           "Payment abc",
	}
	_, httpAddr, _, _ := startProxyWithTransforms(t, []transform.Transformer{tr})

	resp, err := proxyClient(t, httpAddr).Get(upstream.URL + "/paid")
	require.NoError(t, err)
	defer resp.Body.Close()

	body, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, "paid content", string(body))
	require.Equal(t, int32(2), upstreamCalls.Load())
	// The request pipeline re-ran on the retried request.
	require.Equal(t, int32(2), tr.reqCalls.Load())
	// Response transforms ran on the challenge and on the retried response.
	require.Equal(t, int32(2), tr.resCalls.Load())
}

func TestHTTPProxy_RetryReplaysBufferedBody(t *testing.T) {
	const reqBody = "post payload"
	var bodies []string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body) // test handler; body content asserted below
		bodies = append(bodies, string(b))
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusPaymentRequired)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer upstream.Close()

	tr := &challengeRetryTransform{
		challengeStatus: http.StatusPaymentRequired,
		header:          "Authorization",
		value:           "Payment abc",
		bufferRequest:   true,
	}
	_, httpAddr, _, _ := startProxyWithTransforms(t, []transform.Transformer{tr})

	resp, err := proxyClient(t, httpAddr).Post(upstream.URL+"/paid", "text/plain", strings.NewReader(reqBody))
	require.NoError(t, err)
	defer resp.Body.Close()

	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, []string{reqBody, reqBody}, bodies)
}

func TestHTTPProxy_RetryCapPassesResponseThrough(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		upstreamCalls.Add(1)
		w.WriteHeader(http.StatusPaymentRequired)
	}))
	defer upstream.Close()

	tr := &challengeRetryTransform{
		challengeStatus: http.StatusPaymentRequired,
		header:          "Authorization",
		value:           "Payment abc",
		alwaysRetry:     true,
	}
	_, httpAddr, _, _ := startProxyWithTransforms(t, []transform.Transformer{tr})

	resp, err := proxyClient(t, httpAddr).Get(upstream.URL + "/paid")
	require.NoError(t, err)
	defer resp.Body.Close()

	// The transform retried forever; the proxy honored one retry, then passed
	// the response through.
	require.Equal(t, http.StatusPaymentRequired, resp.StatusCode)
	require.Equal(t, int32(2), upstreamCalls.Load())
}

func TestHTTPProxy_RetryUnreplayableBodyPassesResponseThrough(t *testing.T) {
	var upstreamCalls atomic.Int32
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		upstreamCalls.Add(1)
		_, _ = io.Copy(io.Discard, r.Body) // test handler; drain so the client finishes the send
		w.WriteHeader(http.StatusPaymentRequired)
	}))
	defer upstream.Close()

	// bufferRequest is false: the body streams to the upstream without
	// buffering, so it cannot be replayed and the retry must be refused.
	tr := &challengeRetryTransform{
		challengeStatus: http.StatusPaymentRequired,
		header:          "Authorization",
		value:           "Payment abc",
	}
	_, httpAddr, _, _ := startProxyWithTransforms(t, []transform.Transformer{tr})

	resp, err := proxyClient(t, httpAddr).Post(upstream.URL+"/paid", "text/plain", strings.NewReader("cannot replay"))
	require.NoError(t, err)
	defer resp.Body.Close()

	require.Equal(t, http.StatusPaymentRequired, resp.StatusCode)
	require.Equal(t, int32(1), upstreamCalls.Load())
}
