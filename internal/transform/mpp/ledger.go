package mpp

import (
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"sync"
	"time"

	"github.com/ironsh/iron-proxy/internal/transform"
)

// defaultLedgerTTL is how long a payment attempt blocks further payments for
// the same logical operation. Within this window a repeated 402 for the same
// request never triggers a second signature: either our payment is still
// settling, or the server rejected it and paying again would double-spend.
const defaultLedgerTTL = 5 * time.Minute

// ledgerMaxEntries bounds ledger growth; expired entries are swept when the
// ledger fills up.
const ledgerMaxEntries = 10_000

// ledger records payment attempts per logical operation so the transform
// never signs twice for the same request, including after ambiguous outcomes
// (payment sent, response lost). Entries expire after ttl.
type ledger struct {
	mu      sync.Mutex
	ttl     time.Duration
	entries map[string]time.Time
	now     func() time.Time
}

func newLedger(ttl time.Duration) *ledger {
	if ttl <= 0 {
		ttl = defaultLedgerTTL
	}
	return &ledger{
		ttl:     ttl,
		entries: make(map[string]time.Time),
		now:     time.Now,
	}
}

// tryReserve records a payment attempt for key. Returns false if an attempt
// for the same key is already recorded within the TTL, meaning the caller
// must not sign another payment.
func (l *ledger) tryReserve(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if at, ok := l.entries[key]; ok && now.Sub(at) < l.ttl {
		return false
	}
	if len(l.entries) >= ledgerMaxEntries {
		for k, at := range l.entries {
			if now.Sub(at) >= l.ttl {
				delete(l.entries, k)
			}
		}
	}
	l.entries[key] = now
	return true
}

// release removes a reservation after a failure that provably did not send a
// payment (e.g. the signer errored before producing a credential), so a later
// identical request may try again.
func (l *ledger) release(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	delete(l.entries, key)
}

// operationKey identifies the logical operation a payment belongs to:
// method + URL + the Idempotency-Key header when present, otherwise a hash
// of the buffered request body. Requests that would repeat the same
// side-effecting call map to the same key.
func operationKey(req *http.Request) string {
	h := sha256.New()
	io.WriteString(h, req.Method)
	io.WriteString(h, "\x00")
	io.WriteString(h, req.URL.String())
	io.WriteString(h, "\x00")
	if idem := req.Header.Get("Idempotency-Key"); idem != "" {
		io.WriteString(h, "idempotency:"+idem)
	} else {
		body := transform.RequireBufferedBody(req.Body)
		body.Reset()
		// The body is buffered by TransformRequest before any payment can be
		// attempted, so this read serves from memory. An unexpected read
		// error only weakens the key, not the payment itself.
		_, _ = io.Copy(h, body)
		body.Reset()
	}
	return hex.EncodeToString(h.Sum(nil))
}
