// Package mpp implements a buyer-side MPP (HTTP Payment Authentication
// scheme) transform: it detects 402 Payment Required challenges from
// configured hosts, signs a Tempo charge with the proxy-held payer key, and
// replays the request with an Authorization: Payment credential — so
// workloads behind the proxy consume paid APIs without holding keys or
// speaking the payment protocol.
//
// Flow, per the MPP core spec (draft-httpauth-payment-00) and the Tempo
// charge method (draft-tempo-charge-00):
//
//  1. The workload's request goes upstream unmodified.
//  2. The upstream answers 402 with one or more WWW-Authenticate: Payment
//     challenges.
//  3. The transform selects a tempo/charge challenge, validates it against
//     the configured spend policy, signs a Tempo transaction with the payer
//     key (sponsored and non-sponsored charges are both handled by the
//     mpp-go client based on the challenge's feePayer flag), sets
//     Authorization: Payment <credential>, and returns ActionRetry.
//  4. The proxy replays the request; the upstream verifies, settles, and
//     responds with the content plus a Payment-Receipt header, which the
//     transform records in the audit annotations.
//
// Any policy denial or signing failure passes the original 402 through
// unchanged, with the reason annotated — the transform degrades to
// invisible, never to broken.
//
// Payments are only ever attempted once per logical operation (method + URL
// + Idempotency-Key or body hash) within a TTL window: after an ambiguous
// outcome (payment sent, response lost) the transform refuses to sign again
// rather than risk a double spend.
//
// Like all header-injecting transforms this requires MITM mode; sni-only
// mode has no headers to read or mutate. The request body is buffered on
// matching hosts so it can be replayed; requests whose bodies exceed the
// proxy's max_request_body_bytes are not paid for.
package mpp

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/ironsh/iron-proxy/internal/hostmatch"
	"github.com/ironsh/iron-proxy/internal/transform"
	"github.com/ironsh/iron-proxy/internal/transform/secrets"
	mpppkg "github.com/tempoxyz/mpp-go/pkg/mpp"
	"github.com/tempoxyz/mpp-go/pkg/tempo"
	chargeclient "github.com/tempoxyz/mpp-go/pkg/tempo/client"
)

func init() {
	transform.Register("mpp", factory)
}

type config struct {
	// PrivateKey is a secrets source (same forms as the secrets transform)
	// resolving to the Tempo payer private key.
	PrivateKey yaml.Node `yaml:"private_key"`
	// RPCURL is the Tempo JSON-RPC endpoint used for chain-id verification,
	// gas estimation, and (for non-sponsored charges) nonce reads.
	RPCURL string `yaml:"rpc_url"`
	// ChainID restricts charges to one Tempo chain when set.
	ChainID int64 `yaml:"chain_id,omitempty"`
	// ClientID is folded into payment attribution memos.
	ClientID string `yaml:"client_id,omitempty"`

	// MaxAmountPerRequest is the per-charge ceiling in token base units.
	MaxAmountPerRequest string `yaml:"max_amount_per_request"`
	// DailyBudget caps total base units signed per UTC day. Empty = unlimited.
	DailyBudget string `yaml:"daily_budget,omitempty"`
	// Currencies is the allowlist of token contract addresses to pay with.
	Currencies []string `yaml:"currencies"`
	// Recipients optionally allowlists payee addresses (including splits).
	Recipients []string `yaml:"recipients,omitempty"`
	// AllowSplits permits challenges that route part of the charge to
	// additional recipients.
	AllowSplits bool `yaml:"allow_splits,omitempty"`
	// Rules scopes the transform to hosts/methods/paths that may be paid for.
	Rules []hostmatch.RuleConfig `yaml:"rules"`
}

// credentialCreator abstracts the mpp-go Tempo charge client so tests can
// stub signing.
type credentialCreator interface {
	CreateCredential(ctx context.Context, challenge *mpppkg.Challenge) (*mpppkg.Credential, error)
}

// newCreatorFunc builds the real signer from a resolved private key. Pulled
// out so tests can inject a stub without touching RPC.
type newCreatorFunc func(privateKey string) (credentialCreator, error)

// MPP is the transform.
type MPP struct {
	logger     *slog.Logger
	rules      []hostmatch.Rule
	policy     *policy
	ledger     *ledger
	keySource  secrets.Source
	newCreator newCreatorFunc

	mu      sync.Mutex
	creator credentialCreator
}

func factory(cfg yaml.Node, logger *slog.Logger) (transform.Transformer, error) {
	var c config
	if err := cfg.Decode(&c); err != nil {
		return nil, fmt.Errorf("parsing mpp config: %w", err)
	}
	return newFromConfig(c, logger, secrets.BuildSource, nil)
}

func newFromConfig(c config, logger *slog.Logger, buildSource func(yaml.Node, *slog.Logger) (secrets.Source, error), newCreator newCreatorFunc) (*MPP, error) {
	if c.RPCURL == "" {
		return nil, fmt.Errorf("mpp: rpc_url is required")
	}
	if len(c.Rules) == 0 {
		return nil, fmt.Errorf("mpp: at least one rule is required")
	}
	if c.PrivateKey.IsZero() {
		return nil, fmt.Errorf("mpp: private_key is required")
	}
	rules, err := hostmatch.CompileRules(c.Rules, "mpp")
	if err != nil {
		return nil, err
	}
	pol, err := newPolicy(c)
	if err != nil {
		return nil, fmt.Errorf("mpp: %w", err)
	}
	keySource, err := buildSource(c.PrivateKey, logger)
	if err != nil {
		return nil, fmt.Errorf("mpp: private_key: %w", err)
	}
	if newCreator == nil {
		newCreator = func(privateKey string) (credentialCreator, error) {
			method, err := chargeclient.New(chargeclient.Config{
				PrivateKey: privateKey,
				RPCURL:     c.RPCURL,
				ChainID:    c.ChainID,
				ClientID:   c.ClientID,
			})
			if err != nil {
				// Deliberately not wrapped: the underlying error may echo
				// the malformed key material.
				return nil, fmt.Errorf("mpp: initializing tempo signer failed")
			}
			return method, nil
		}
	}
	return &MPP{
		logger:     logger,
		rules:      rules,
		policy:     pol,
		ledger:     newLedger(0),
		keySource:  keySource,
		newCreator: newCreator,
	}, nil
}

// Name implements transform.Transformer.
func (t *MPP) Name() string { return "mpp" }

// TransformRequest buffers the request body on matching hosts so the request
// can be replayed if the response turns out to be a payable 402.
func (t *MPP) TransformRequest(_ context.Context, tctx *transform.TransformContext, req *http.Request) (*transform.TransformResult, error) {
	if tctx.Mode != transform.ModeMITM || !hostmatch.MatchAnyRule(t.rules, req) {
		return &transform.TransformResult{Action: transform.ActionContinue}, nil
	}
	if _, err := io.Copy(io.Discard, req.Body); err != nil {
		return nil, fmt.Errorf("buffering request body: %w", err)
	}
	return &transform.TransformResult{Action: transform.ActionContinue}, nil
}

// TransformResponse pays tempo/charge challenges on matching hosts and
// records receipts.
func (t *MPP) TransformResponse(ctx context.Context, tctx *transform.TransformContext, req *http.Request, resp *http.Response) (*transform.TransformResult, error) {
	cont := &transform.TransformResult{Action: transform.ActionContinue}
	if tctx.Mode != transform.ModeMITM || !hostmatch.MatchAnyRule(t.rules, req) {
		return cont, nil
	}

	if header := resp.Header.Get("Payment-Receipt"); header != "" {
		if receipt, err := mpppkg.FromPaymentReceipt(header); err == nil {
			tctx.Annotate("receipt", map[string]any{
				"status":    receipt.Status,
				"reference": receipt.Reference,
				"timestamp": receipt.Timestamp.Format(time.RFC3339),
			})
		}
	}

	if resp.StatusCode != http.StatusPaymentRequired {
		return cont, nil
	}
	// An Authorization header means either the workload does its own auth or
	// we already paid on the previous attempt and the server still said 402.
	// Both cases pass through: never sign over existing credentials, never
	// pay twice for one request.
	if req.Header.Get("Authorization") != "" {
		tctx.Annotate("skipped", "request already carries an Authorization header")
		return cont, nil
	}

	challenge := t.selectChallenge(resp)
	if challenge == nil {
		tctx.Annotate("skipped", "no usable tempo/charge challenge in WWW-Authenticate")
		return cont, nil
	}

	chargeRequest, err := tempo.ParseChargeRequest(challenge.Request)
	if err != nil {
		tctx.Annotate("skipped", fmt.Sprintf("unparseable charge request: %v", err))
		return cont, nil
	}

	amount, err := t.policy.check(chargeRequest)
	if err != nil {
		tctx.Annotate("denied", err.Error())
		t.logger.Warn("mpp: payment denied by policy", slog.String("host", req.Host), slog.String("reason", err.Error()))
		return cont, nil
	}

	// The proxy cannot replay a body it never buffered, and a body truncated
	// by max_request_body_bytes must not be replayed corrupted.
	body := transform.RequireBufferedBody(req.Body)
	if body.Len() < 0 && req.ContentLength != 0 {
		tctx.Annotate("denied", "request body was not buffered and cannot be replayed")
		return cont, nil
	}
	if req.ContentLength > 0 && int64(body.Len()) != req.ContentLength {
		tctx.Annotate("denied", "request body was truncated by the proxy body limit and cannot be replayed")
		return cont, nil
	}

	opKey := operationKey(req)
	if !t.ledger.tryReserve(opKey) {
		tctx.Annotate("denied", "a payment for this operation was already attempted recently")
		t.logger.Warn("mpp: refusing repeat payment for operation", slog.String("host", req.Host))
		return cont, nil
	}

	if err := t.policy.reserveBudget(amount); err != nil {
		t.ledger.release(opKey)
		tctx.Annotate("denied", err.Error())
		t.logger.Warn("mpp: payment denied by budget", slog.String("host", req.Host), slog.String("reason", err.Error()))
		return cont, nil
	}

	creator, err := t.creatorFor(ctx)
	if err != nil {
		t.ledger.release(opKey)
		t.policy.refundBudget(amount)
		tctx.Annotate("error", err.Error())
		t.logger.Warn("mpp: signer unavailable", slog.String("host", req.Host), slog.String("error", err.Error()))
		return cont, nil
	}
	credential, err := creator.CreateCredential(ctx, challenge)
	if err != nil {
		t.ledger.release(opKey)
		t.policy.refundBudget(amount)
		tctx.Annotate("error", fmt.Sprintf("creating credential: %v", err))
		t.logger.Warn("mpp: creating credential failed", slog.String("host", req.Host), slog.String("error", err.Error()))
		return cont, nil
	}

	req.Header.Set("Authorization", credential.ToAuthorization())
	tctx.Annotate("payment", map[string]any{
		"challenge_id": challenge.ID,
		"amount":       chargeRequest.Amount,
		"currency":     chargeRequest.Currency,
		"recipient":    chargeRequest.Recipient,
		"fee_payer":    chargeRequest.MethodDetails.FeePayer,
	})
	return &transform.TransformResult{Action: transform.ActionRetry}, nil
}

// selectChallenge returns the first usable tempo/charge challenge across all
// WWW-Authenticate header values, or nil.
func (t *MPP) selectChallenge(resp *http.Response) *mpppkg.Challenge {
	for _, header := range resp.Header.Values("WWW-Authenticate") {
		for _, part := range mpppkg.SplitAuthenticate(header) {
			challenge, err := mpppkg.FromAuthenticate(part)
			if err != nil {
				continue // not a Payment challenge (e.g. Bearer), or malformed
			}
			if challenge.Method != tempo.MethodName || challenge.Intent != tempo.IntentCharge {
				continue
			}
			if challenge.Expires != "" {
				expires, err := time.Parse(time.RFC3339, challenge.Expires)
				if err != nil || !expires.After(time.Now()) {
					continue
				}
			}
			return challenge
		}
	}
	return nil
}

// creatorFor lazily resolves the payer key and constructs the signer once.
func (t *MPP) creatorFor(ctx context.Context) (credentialCreator, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.creator != nil {
		return t.creator, nil
	}
	key, err := t.keySource.Get(ctx)
	if err != nil {
		return nil, fmt.Errorf("resolving payer key from %s: %w", t.keySource.Name(), err)
	}
	creator, err := t.newCreator(key)
	if err != nil {
		return nil, err
	}
	t.creator = creator
	return creator, nil
}
