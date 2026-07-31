package mpp

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"gopkg.in/yaml.v3"

	"github.com/ironsh/iron-proxy/internal/hostmatch"
	"github.com/ironsh/iron-proxy/internal/transform"
	"github.com/ironsh/iron-proxy/internal/transform/secrets"
	mpppkg "github.com/tempoxyz/mpp-go/pkg/mpp"
	"github.com/tempoxyz/mpp-go/pkg/tempo"
	chargeclient "github.com/tempoxyz/mpp-go/pkg/tempo/client"
	temporpc "github.com/tempoxyz/tempo-go/pkg/client"
)

const (
	testHost      = "api.example.com"
	testRealm     = "api.example.com"
	testSecret    = "challenge-signing-secret"
	testCurrency  = "0x20c0000000000000000000000000000000000001"
	testRecipient = "0x1111111111111111111111111111111111111111"
	otherAddress  = "0x2222222222222222222222222222222222222222"
	testChainID   = 5555
	// testPrivateKey is a throwaway key used only to exercise real signing.
	testPrivateKey = "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d"
)

// --- test doubles ---

type staticSource struct {
	name  string
	value string
	err   error
	calls atomic.Int64
}

func (s *staticSource) Name() string { return s.name }
func (s *staticSource) Get(context.Context) (string, error) {
	s.calls.Add(1)
	return s.value, s.err
}

func staticBuilder(src secrets.Source) func(yaml.Node, *slog.Logger) (secrets.Source, error) {
	return func(yaml.Node, *slog.Logger) (secrets.Source, error) { return src, nil }
}

// stubCreator returns a canned credential without touching RPC or keys.
type stubCreator struct {
	calls atomic.Int64
	err   error
}

func (s *stubCreator) CreateCredential(_ context.Context, challenge *mpppkg.Challenge) (*mpppkg.Credential, error) {
	s.calls.Add(1)
	if s.err != nil {
		return nil, s.err
	}
	return &mpppkg.Credential{
		Challenge: challenge.ToEcho(),
		Payload:   map[string]any{"type": "transaction", "signature": "0xstub"},
	}, nil
}

// fakeRPC serves the JSON-RPC surface the mpp-go charge client needs so both
// sponsored and non-sponsored signing run offline and deterministically.
type fakeRPC struct {
	chainID    uint64
	nonce      uint64
	nonceCalls atomic.Int64
}

func (f *fakeRPC) GetChainID(context.Context) (uint64, error) { return f.chainID, nil }
func (f *fakeRPC) GetTransactionCount(context.Context, string) (uint64, error) {
	f.nonceCalls.Add(1)
	return f.nonce, nil
}
func (f *fakeRPC) SendRawTransaction(context.Context, string) (string, error) {
	return "", fmt.Errorf("fakeRPC: SendRawTransaction not supported")
}
func (f *fakeRPC) SendRequest(_ context.Context, method string, _ ...interface{}) (*temporpc.JSONRPCResponse, error) {
	switch method {
	case "eth_gasPrice":
		return &temporpc.JSONRPCResponse{Result: "0x3b9aca00"}, nil
	default:
		return nil, fmt.Errorf("fakeRPC: unsupported method %s", method)
	}
}

// --- helpers ---

func yamlFromString(t *testing.T, src string) yaml.Node {
	t.Helper()
	var node yaml.Node
	require.NoError(t, yaml.Unmarshal([]byte(src), &node))
	return *node.Content[0]
}

func testConfig(t *testing.T) config {
	t.Helper()
	return config{
		PrivateKey:          yamlFromString(t, "type: env\nvar: MPP_TEST_KEY"),
		RPCURL:              "https://rpc.test.invalid",
		MaxAmountPerRequest: "1000000", // 1.00 at 6 decimals
		Currencies:          []string{testCurrency},
		Rules:               []hostmatch.RuleConfig{{Host: testHost}},
	}
}

func newTestTransform(t *testing.T, cfg config, creator credentialCreator) *MPP {
	t.Helper()
	src := &staticSource{name: "static", value: testPrivateKey}
	m, err := newFromConfig(cfg, slog.Default(), staticBuilder(src), func(string) (credentialCreator, error) {
		return creator, nil
	})
	require.NoError(t, err)
	return m
}

func newContext() *transform.TransformContext {
	return &transform.TransformContext{Mode: transform.ModeMITM, Logger: slog.Default()}
}

func requestWithBody(t *testing.T, method, rawURL string, body []byte) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, rawURL, nil)
	require.NoError(t, err)
	if body == nil {
		req.Body = transform.NewBufferedBody(http.NoBody, 0)
	} else {
		req.Body = transform.NewBufferedBody(io.NopCloser(bytes.NewReader(body)), 0)
		req.ContentLength = int64(len(body))
	}
	req.Host = req.URL.Host
	return req
}

// chargeParams returns a challenge request within testConfig's policy.
func chargeParams() tempo.ChargeRequestParams {
	return tempo.ChargeRequestParams{
		Amount:    "0.50",
		Decimals:  6,
		Currency:  testCurrency,
		Recipient: testRecipient,
		ChainID:   testChainID,
		FeePayer:  true,
	}
}

func challengeFor(t *testing.T, params tempo.ChargeRequestParams, opts ...mpppkg.ChallengeOption) *mpppkg.Challenge {
	t.Helper()
	request, err := tempo.NormalizeChargeRequest(params)
	require.NoError(t, err)
	return mpppkg.NewChallenge(testSecret, testRealm, tempo.MethodName, tempo.IntentCharge, request.Map(), opts...)
}

func response402(headers ...string) *http.Response {
	resp := &http.Response{
		StatusCode: http.StatusPaymentRequired,
		Header:     http.Header{},
		Body:       http.NoBody,
	}
	for _, h := range headers {
		resp.Header.Add("WWW-Authenticate", h)
	}
	return resp
}

// --- construction ---

func TestNewFromConfigValidation(t *testing.T) {
	cases := []struct {
		name    string
		mutate  func(*config)
		wantErr string
	}{
		{"missing rpc_url", func(c *config) { c.RPCURL = "" }, "rpc_url is required"},
		{"missing rules", func(c *config) { c.Rules = nil }, "rule is required"},
		{"missing private_key", func(c *config) { c.PrivateKey = yaml.Node{} }, "private_key is required"},
		{"bad max amount", func(c *config) { c.MaxAmountPerRequest = "1.5" }, "max_amount_per_request"},
		{"zero max amount", func(c *config) { c.MaxAmountPerRequest = "0" }, "max_amount_per_request"},
		{"missing currencies", func(c *config) { c.Currencies = nil }, "currencies"},
		{"bad daily budget", func(c *config) { c.DailyBudget = "lots" }, "daily_budget"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t)
			tc.mutate(&cfg)
			src := &staticSource{name: "static", value: testPrivateKey}
			_, err := newFromConfig(cfg, slog.Default(), staticBuilder(src), nil)
			require.ErrorContains(t, err, tc.wantErr)
		})
	}
}

func TestFactoryFromYAML(t *testing.T) {
	node := yamlFromString(t, `
private_key:
  type: env
  var: MPP_TEST_KEY
rpc_url: https://rpc.test.invalid
max_amount_per_request: "1000000"
currencies:
  - `+testCurrency+`
rules:
  - host: `+testHost+`
`)
	tr, err := factory(node, slog.Default())
	require.NoError(t, err)
	require.Equal(t, "mpp", tr.Name())
}

// --- payment flow ---

func TestPaysChallengeAndRetries(t *testing.T) {
	creator := &stubCreator{}
	m := newTestTransform(t, testConfig(t), creator)
	req := requestWithBody(t, http.MethodPost, "https://"+testHost+"/v1/things", []byte(`{"a":1}`))
	tctx := newContext()

	_, err := m.TransformRequest(context.Background(), tctx, req)
	require.NoError(t, err)
	require.GreaterOrEqual(t, transform.RequireBufferedBody(req.Body).Len(), 0, "matching request body must be buffered")

	challenge := challengeFor(t, chargeParams())
	result, err := m.TransformResponse(context.Background(), tctx, req, response402(mpppkg.FormatAuthenticate(challenge, testRealm)))
	require.NoError(t, err)
	require.Equal(t, transform.ActionRetry, result.Action)
	require.Equal(t, int64(1), creator.calls.Load())

	auth := req.Header.Get("Authorization")
	require.True(t, strings.HasPrefix(auth, "Payment "), "Authorization = %q", auth)
	credential, err := mpppkg.ParseCredential(auth)
	require.NoError(t, err)
	require.Equal(t, challenge.ID, credential.Challenge.ID)

	annotations := tctx.DrainAnnotations()
	require.Contains(t, annotations, "payment")
}

func TestPassThrough(t *testing.T) {
	validHeader := func(t *testing.T) string {
		return mpppkg.FormatAuthenticate(challengeFor(t, chargeParams()), testRealm)
	}
	cases := []struct {
		name string
		req  func(*testing.T) *http.Request
		resp func(*testing.T) *http.Response
	}{
		{
			"non-matching host",
			func(t *testing.T) *http.Request {
				return requestWithBody(t, http.MethodGet, "https://other.example.com/v1", nil)
			},
			func(t *testing.T) *http.Response { return response402(validHeader(t)) },
		},
		{
			"non-402 response",
			func(t *testing.T) *http.Request {
				return requestWithBody(t, http.MethodGet, "https://"+testHost+"/v1", nil)
			},
			func(t *testing.T) *http.Response {
				return &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}
			},
		},
		{
			"existing authorization",
			func(t *testing.T) *http.Request {
				req := requestWithBody(t, http.MethodGet, "https://"+testHost+"/v1", nil)
				req.Header.Set("Authorization", "Bearer app-token")
				return req
			},
			func(t *testing.T) *http.Response { return response402(validHeader(t)) },
		},
		{
			"no payment challenge",
			func(t *testing.T) *http.Request {
				return requestWithBody(t, http.MethodGet, "https://"+testHost+"/v1", nil)
			},
			func(t *testing.T) *http.Response { return response402(`Bearer realm="api"`) },
		},
		{
			"unsupported method",
			func(t *testing.T) *http.Request {
				return requestWithBody(t, http.MethodGet, "https://"+testHost+"/v1", nil)
			},
			func(t *testing.T) *http.Response {
				request, err := tempo.NormalizeChargeRequest(chargeParams())
				require.NoError(t, err)
				ch := mpppkg.NewChallenge(testSecret, testRealm, "lightning", tempo.IntentCharge, request.Map())
				return response402(mpppkg.FormatAuthenticate(ch, testRealm))
			},
		},
		{
			"expired challenge",
			func(t *testing.T) *http.Request {
				return requestWithBody(t, http.MethodGet, "https://"+testHost+"/v1", nil)
			},
			func(t *testing.T) *http.Response {
				expired := time.Now().Add(-time.Minute).UTC().Format(time.RFC3339)
				ch := challengeFor(t, chargeParams(), mpppkg.WithExpires(expired))
				return response402(mpppkg.FormatAuthenticate(ch, testRealm))
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			creator := &stubCreator{}
			m := newTestTransform(t, testConfig(t), creator)
			req := tc.req(t)
			hadAuth := req.Header.Get("Authorization")

			result, err := m.TransformResponse(context.Background(), newContext(), req, tc.resp(t))
			require.NoError(t, err)
			require.Equal(t, transform.ActionContinue, result.Action)
			require.Equal(t, hadAuth, req.Header.Get("Authorization"))
			require.Zero(t, creator.calls.Load())
		})
	}
}

func TestSelectsPaymentChallengeAmongOthers(t *testing.T) {
	creator := &stubCreator{}
	m := newTestTransform(t, testConfig(t), creator)
	req := requestWithBody(t, http.MethodGet, "https://"+testHost+"/v1", nil)

	challenge := challengeFor(t, chargeParams())
	resp := response402(
		`Bearer realm="api", error="payment_required"`,
		mpppkg.FormatAuthenticate(challenge, testRealm),
	)
	result, err := m.TransformResponse(context.Background(), newContext(), req, resp)
	require.NoError(t, err)
	require.Equal(t, transform.ActionRetry, result.Action)
	require.Equal(t, int64(1), creator.calls.Load())
}

// --- policy ---

func TestPolicyDenials(t *testing.T) {
	cases := []struct {
		name       string
		mutateCfg  func(*config)
		params     func() tempo.ChargeRequestParams
		wantReason string
	}{
		{
			"amount over per-request max",
			nil,
			func() tempo.ChargeRequestParams {
				p := chargeParams()
				p.Amount = "2.00" // 2000000 > 1000000
				return p
			},
			"exceeds max_amount_per_request",
		},
		{
			"currency not allowlisted",
			nil,
			func() tempo.ChargeRequestParams {
				p := chargeParams()
				p.Currency = otherAddress
				return p
			},
			"not in the allowlist",
		},
		{
			"recipient not allowlisted",
			func(c *config) { c.Recipients = []string{otherAddress} },
			chargeParams,
			"not in the allowlist",
		},
		{
			"splits denied by default",
			nil,
			func() tempo.ChargeRequestParams {
				p := chargeParams()
				p.Splits = []tempo.SplitParams{{Amount: "0.10", Recipient: otherAddress}}
				return p
			},
			"allow_splits is false",
		},
		{
			"split recipient not allowlisted",
			func(c *config) {
				c.AllowSplits = true
				c.Recipients = []string{testRecipient}
			},
			func() tempo.ChargeRequestParams {
				p := chargeParams()
				p.Splits = []tempo.SplitParams{{Amount: "0.10", Recipient: otherAddress}}
				return p
			},
			"not in the allowlist",
		},
		{
			"chain id mismatch",
			func(c *config) { c.ChainID = testChainID + 1 },
			chargeParams,
			"does not match configured chain_id",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testConfig(t)
			if tc.mutateCfg != nil {
				tc.mutateCfg(&cfg)
			}
			creator := &stubCreator{}
			m := newTestTransform(t, cfg, creator)
			req := requestWithBody(t, http.MethodGet, "https://"+testHost+"/v1", nil)
			tctx := newContext()

			challenge := challengeFor(t, tc.params())
			result, err := m.TransformResponse(context.Background(), tctx, req, response402(mpppkg.FormatAuthenticate(challenge, testRealm)))
			require.NoError(t, err)
			require.Equal(t, transform.ActionContinue, result.Action)
			require.Empty(t, req.Header.Get("Authorization"))
			require.Zero(t, creator.calls.Load())
			require.Contains(t, fmt.Sprint(tctx.DrainAnnotations()["denied"]), tc.wantReason)
		})
	}
}

func TestAllowedSplitsPay(t *testing.T) {
	cfg := testConfig(t)
	cfg.AllowSplits = true
	creator := &stubCreator{}
	m := newTestTransform(t, cfg, creator)
	req := requestWithBody(t, http.MethodGet, "https://"+testHost+"/v1", nil)

	params := chargeParams()
	params.Splits = []tempo.SplitParams{{Amount: "0.10", Recipient: otherAddress}}
	challenge := challengeFor(t, params)
	result, err := m.TransformResponse(context.Background(), newContext(), req, response402(mpppkg.FormatAuthenticate(challenge, testRealm)))
	require.NoError(t, err)
	require.Equal(t, transform.ActionRetry, result.Action)
}

func TestDailyBudget(t *testing.T) {
	cfg := testConfig(t)
	cfg.DailyBudget = "800000" // one 0.50 charge fits, two do not
	creator := &stubCreator{}
	m := newTestTransform(t, cfg, creator)
	now := time.Date(2026, 7, 31, 12, 0, 0, 0, time.UTC)
	m.policy.now = func() time.Time { return now }

	header := mpppkg.FormatAuthenticate(challengeFor(t, chargeParams()), testRealm)
	pay := func(path string) (*transform.TransformResult, *transform.TransformContext) {
		req := requestWithBody(t, http.MethodGet, "https://"+testHost+path, nil)
		tctx := newContext()
		result, err := m.TransformResponse(context.Background(), tctx, req, response402(header))
		require.NoError(t, err)
		return result, tctx
	}

	result, _ := pay("/first")
	require.Equal(t, transform.ActionRetry, result.Action)

	result, tctx := pay("/second")
	require.Equal(t, transform.ActionContinue, result.Action)
	require.Contains(t, fmt.Sprint(tctx.DrainAnnotations()["denied"]), "daily budget")

	// The budget resets on the next UTC day.
	now = now.Add(24 * time.Hour)
	result, _ = pay("/third")
	require.Equal(t, transform.ActionRetry, result.Action)
}

func TestSignerFailureRefundsBudgetAndLedger(t *testing.T) {
	cfg := testConfig(t)
	cfg.DailyBudget = "500000" // exactly one 0.50 charge
	creator := &stubCreator{err: fmt.Errorf("signer exploded")}
	m := newTestTransform(t, cfg, creator)

	header := mpppkg.FormatAuthenticate(challengeFor(t, chargeParams()), testRealm)
	req := requestWithBody(t, http.MethodGet, "https://"+testHost+"/v1", nil)
	tctx := newContext()

	result, err := m.TransformResponse(context.Background(), tctx, req, response402(header))
	require.NoError(t, err)
	require.Equal(t, transform.ActionContinue, result.Action)
	require.Contains(t, fmt.Sprint(tctx.DrainAnnotations()["error"]), "creating credential")

	// The failed attempt must not consume the budget or the ledger slot:
	// the same operation pays once the signer recovers.
	creator.err = nil
	req = requestWithBody(t, http.MethodGet, "https://"+testHost+"/v1", nil)
	result, err = m.TransformResponse(context.Background(), newContext(), req, response402(header))
	require.NoError(t, err)
	require.Equal(t, transform.ActionRetry, result.Action)
}

// --- double-spend protection ---

func TestLedgerRefusesRepeatPayment(t *testing.T) {
	creator := &stubCreator{}
	m := newTestTransform(t, testConfig(t), creator)
	header := mpppkg.FormatAuthenticate(challengeFor(t, chargeParams()), testRealm)
	attempt := func(body string) (*transform.TransformResult, *transform.TransformContext) {
		req := requestWithBody(t, http.MethodPost, "https://"+testHost+"/v1/charge", []byte(body))
		tctx := newContext()
		_, err := m.TransformRequest(context.Background(), tctx, req)
		require.NoError(t, err)
		result, err := m.TransformResponse(context.Background(), tctx, req, response402(header))
		require.NoError(t, err)
		return result, tctx
	}

	result, _ := attempt(`{"order":42}`)
	require.Equal(t, transform.ActionRetry, result.Action)

	// The same logical operation re-issued (payment sent, response lost)
	// must not be paid again inside the TTL window.
	result, tctx := attempt(`{"order":42}`)
	require.Equal(t, transform.ActionContinue, result.Action)
	require.Contains(t, fmt.Sprint(tctx.DrainAnnotations()["denied"]), "already attempted")
	require.Equal(t, int64(1), creator.calls.Load())

	// A different operation still pays.
	result, _ = attempt(`{"order":43}`)
	require.Equal(t, transform.ActionRetry, result.Action)
}

func TestOperationKey(t *testing.T) {
	a := requestWithBody(t, http.MethodPost, "https://"+testHost+"/v1", []byte("one"))
	b := requestWithBody(t, http.MethodPost, "https://"+testHost+"/v1", []byte("two"))
	require.NotEqual(t, operationKey(a), operationKey(b), "different bodies are different operations")

	c := requestWithBody(t, http.MethodPost, "https://"+testHost+"/v1", []byte("one"))
	d := requestWithBody(t, http.MethodPost, "https://"+testHost+"/v1", []byte("two"))
	c.Header.Set("Idempotency-Key", "abc")
	d.Header.Set("Idempotency-Key", "abc")
	require.Equal(t, operationKey(c), operationKey(d), "same idempotency key is the same operation")
}

func TestLedgerTTL(t *testing.T) {
	l := newLedger(time.Minute)
	now := time.Unix(1000, 0)
	l.now = func() time.Time { return now }

	require.True(t, l.tryReserve("op"))
	require.False(t, l.tryReserve("op"))

	now = now.Add(2 * time.Minute)
	require.True(t, l.tryReserve("op"), "reservation expires after the TTL")

	l.release("op")
	require.True(t, l.tryReserve("op"), "release frees the slot immediately")
}

// --- body handling ---

func TestRequestBufferingScopedToMatchingHosts(t *testing.T) {
	m := newTestTransform(t, testConfig(t), &stubCreator{})

	matched := requestWithBody(t, http.MethodPost, "https://"+testHost+"/v1", []byte("payload"))
	_, err := m.TransformRequest(context.Background(), newContext(), matched)
	require.NoError(t, err)
	require.Equal(t, len("payload"), transform.RequireBufferedBody(matched.Body).Len())

	other := requestWithBody(t, http.MethodPost, "https://other.example.com/v1", []byte("payload"))
	_, err = m.TransformRequest(context.Background(), newContext(), other)
	require.NoError(t, err)
	require.Equal(t, -1, transform.RequireBufferedBody(other.Body).Len(), "non-matching bodies must stream untouched")
}

func TestTruncatedBodyIsNotPaidFor(t *testing.T) {
	creator := &stubCreator{}
	m := newTestTransform(t, testConfig(t), creator)

	body := []byte("this body exceeds the proxy buffer limit")
	req, err := http.NewRequest(http.MethodPost, "https://"+testHost+"/v1", nil)
	require.NoError(t, err)
	req.Body = transform.NewBufferedBody(io.NopCloser(bytes.NewReader(body)), 8) // silently truncates
	req.ContentLength = int64(len(body))
	req.Host = req.URL.Host

	_, err = m.TransformRequest(context.Background(), newContext(), req)
	require.NoError(t, err)

	tctx := newContext()
	header := mpppkg.FormatAuthenticate(challengeFor(t, chargeParams()), testRealm)
	result, err := m.TransformResponse(context.Background(), tctx, req, response402(header))
	require.NoError(t, err)
	require.Equal(t, transform.ActionContinue, result.Action)
	require.Contains(t, fmt.Sprint(tctx.DrainAnnotations()["denied"]), "truncated")
	require.Zero(t, creator.calls.Load())
}

// --- receipts ---

func TestReceiptAnnotation(t *testing.T) {
	m := newTestTransform(t, testConfig(t), &stubCreator{})
	req := requestWithBody(t, http.MethodGet, "https://"+testHost+"/v1", nil)
	tctx := newContext()

	receipt := mpppkg.Success("0xtxhash")
	resp := &http.Response{StatusCode: http.StatusOK, Header: http.Header{}, Body: http.NoBody}
	resp.Header.Set("Payment-Receipt", receipt.ToPaymentReceipt())

	result, err := m.TransformResponse(context.Background(), tctx, req, resp)
	require.NoError(t, err)
	require.Equal(t, transform.ActionContinue, result.Action)

	annotation, ok := tctx.DrainAnnotations()["receipt"].(map[string]any)
	require.True(t, ok, "receipt annotation missing")
	require.Equal(t, "success", annotation["status"])
	require.Equal(t, "0xtxhash", annotation["reference"])
}

// --- key resolution ---

func TestSignerResolvedLazilyAndCached(t *testing.T) {
	src := &staticSource{name: "static", value: testPrivateKey}
	var built atomic.Int64
	creator := &stubCreator{}
	m, err := newFromConfig(testConfig(t), slog.Default(), staticBuilder(src), func(key string) (credentialCreator, error) {
		built.Add(1)
		require.Equal(t, testPrivateKey, key)
		return creator, nil
	})
	require.NoError(t, err)
	require.Zero(t, src.calls.Load(), "key must not be resolved before the first challenge")

	header := mpppkg.FormatAuthenticate(challengeFor(t, chargeParams()), testRealm)
	for _, path := range []string{"/a", "/b"} {
		req := requestWithBody(t, http.MethodGet, "https://"+testHost+path, nil)
		result, err := m.TransformResponse(context.Background(), newContext(), req, response402(header))
		require.NoError(t, err)
		require.Equal(t, transform.ActionRetry, result.Action)
	}
	require.Equal(t, int64(1), src.calls.Load())
	require.Equal(t, int64(1), built.Load())
}

func TestKeyResolutionFailurePassesThrough(t *testing.T) {
	src := &staticSource{name: "static", err: fmt.Errorf("vault unreachable")}
	m, err := newFromConfig(testConfig(t), slog.Default(), staticBuilder(src), nil)
	require.NoError(t, err)

	header := mpppkg.FormatAuthenticate(challengeFor(t, chargeParams()), testRealm)
	req := requestWithBody(t, http.MethodGet, "https://"+testHost+"/v1", nil)
	tctx := newContext()
	result, err := m.TransformResponse(context.Background(), tctx, req, response402(header))
	require.NoError(t, err)
	require.Equal(t, transform.ActionContinue, result.Action)
	require.Empty(t, req.Header.Get("Authorization"))
	require.Contains(t, fmt.Sprint(tctx.DrainAnnotations()["error"]), "resolving payer key")
}

// --- real signing via mpp-go (sponsored and non-sponsored) ---

func realSignerTransform(t *testing.T, rpc *fakeRPC) *MPP {
	t.Helper()
	src := &staticSource{name: "static", value: testPrivateKey}
	m, err := newFromConfig(testConfig(t), slog.Default(), staticBuilder(src), func(key string) (credentialCreator, error) {
		return chargeclient.New(chargeclient.Config{PrivateKey: key, RPC: rpc})
	})
	require.NoError(t, err)
	return m
}

func signWithRealClient(t *testing.T, feePayer bool) (*fakeRPC, *mpppkg.Credential) {
	t.Helper()
	rpc := &fakeRPC{chainID: testChainID, nonce: 7}
	m := realSignerTransform(t, rpc)

	params := chargeParams()
	params.FeePayer = feePayer
	challenge := challengeFor(t, params)

	req := requestWithBody(t, http.MethodPost, "https://"+testHost+"/v1/things", []byte(`{"a":1}`))
	tctx := newContext()
	_, err := m.TransformRequest(context.Background(), tctx, req)
	require.NoError(t, err)

	result, err := m.TransformResponse(context.Background(), tctx, req, response402(mpppkg.FormatAuthenticate(challenge, testRealm)))
	require.NoError(t, err)
	require.Equal(t, transform.ActionRetry, result.Action)

	credential, err := mpppkg.ParseCredential(req.Header.Get("Authorization"))
	require.NoError(t, err)
	require.Equal(t, challenge.ID, credential.Challenge.ID)
	require.Equal(t, "transaction", credential.Payload["type"])
	signature, _ := credential.Payload["signature"].(string)
	require.NotEmpty(t, signature)
	return rpc, credential
}

func TestSponsoredChargeSignsWithoutNonceLookup(t *testing.T) {
	rpc, _ := signWithRealClient(t, true)
	require.Zero(t, rpc.nonceCalls.Load(), "sponsored charges must not read the payer nonce")
}

func TestNonSponsoredChargeReadsNonce(t *testing.T) {
	rpc, _ := signWithRealClient(t, false)
	require.Equal(t, int64(1), rpc.nonceCalls.Load(), "non-sponsored charges must read the payer nonce")
}

// --- policy unit coverage ---

func TestPolicyBudgetConcurrency(t *testing.T) {
	cfg := testConfig(t)
	cfg.DailyBudget = "500000"
	pol, err := newPolicy(cfg)
	require.NoError(t, err)

	amount := big.NewInt(100000)
	var approved atomic.Int64
	done := make(chan struct{})
	for range 20 {
		go func() {
			if pol.reserveBudget(amount) == nil {
				approved.Add(1)
			}
			done <- struct{}{}
		}()
	}
	for range 20 {
		<-done
	}
	require.Equal(t, int64(5), approved.Load(), "budget admits exactly budget/amount charges")
}
