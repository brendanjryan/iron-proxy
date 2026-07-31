package mpp

import (
	"fmt"
	"math/big"
	"strings"
	"sync"
	"time"

	"github.com/tempoxyz/mpp-go/pkg/tempo"
)

// policy holds the spend controls applied to every charge before signing.
// A single policy instance is shared across concurrent requests.
type policy struct {
	maxAmountPerRequest *big.Int
	currencies          map[string]struct{} // lowercase token addresses
	recipients          map[string]struct{} // lowercase recipient addresses; empty means any
	allowSplits         bool
	chainID             int64 // 0 means any

	// Daily budget accounting. spent accumulates approved charge amounts and
	// resets when the UTC day changes. nil dailyBudget means unlimited.
	mu          sync.Mutex
	dailyBudget *big.Int
	spent       *big.Int
	day         string
	now         func() time.Time
}

func newPolicy(cfg config) (*policy, error) {
	maxAmount, ok := new(big.Int).SetString(cfg.MaxAmountPerRequest, 10)
	if !ok || maxAmount.Sign() <= 0 {
		return nil, fmt.Errorf("max_amount_per_request must be a positive base-unit integer, got %q", cfg.MaxAmountPerRequest)
	}
	var dailyBudget *big.Int
	if cfg.DailyBudget != "" {
		dailyBudget, ok = new(big.Int).SetString(cfg.DailyBudget, 10)
		if !ok || dailyBudget.Sign() <= 0 {
			return nil, fmt.Errorf("daily_budget must be a positive base-unit integer, got %q", cfg.DailyBudget)
		}
	}
	if len(cfg.Currencies) == 0 {
		return nil, fmt.Errorf("currencies allowlist is required")
	}
	currencies := make(map[string]struct{}, len(cfg.Currencies))
	for _, c := range cfg.Currencies {
		currencies[strings.ToLower(c)] = struct{}{}
	}
	recipients := make(map[string]struct{}, len(cfg.Recipients))
	for _, r := range cfg.Recipients {
		recipients[strings.ToLower(r)] = struct{}{}
	}
	return &policy{
		maxAmountPerRequest: maxAmount,
		currencies:          currencies,
		recipients:          recipients,
		allowSplits:         cfg.AllowSplits,
		chainID:             cfg.ChainID,
		dailyBudget:         dailyBudget,
		spent:               new(big.Int),
		now:                 time.Now,
	}, nil
}

// check validates a charge against the policy without reserving budget.
// Returns the parsed total amount on success.
func (p *policy) check(request tempo.ChargeRequest) (*big.Int, error) {
	amount, ok := new(big.Int).SetString(request.Amount, 10)
	if !ok || amount.Sign() < 0 {
		return nil, fmt.Errorf("invalid charge amount %q", request.Amount)
	}
	if amount.Cmp(p.maxAmountPerRequest) > 0 {
		return nil, fmt.Errorf("charge amount %s exceeds max_amount_per_request %s", amount, p.maxAmountPerRequest)
	}
	if _, ok := p.currencies[strings.ToLower(request.Currency)]; !ok {
		return nil, fmt.Errorf("currency %s is not in the allowlist", request.Currency)
	}
	if err := p.checkRecipient(request.Recipient); err != nil {
		return nil, err
	}
	// Split amounts are carved out of the total amount, so the max-amount
	// check above already bounds total spend; splits only need recipient
	// vetting and the allow_splits gate.
	if len(request.MethodDetails.Splits) > 0 {
		if !p.allowSplits {
			return nil, fmt.Errorf("challenge includes splits and allow_splits is false")
		}
		for _, split := range request.MethodDetails.Splits {
			if err := p.checkRecipient(split.Recipient); err != nil {
				return nil, err
			}
		}
	}
	if p.chainID != 0 && request.MethodDetails.ChainID != nil && *request.MethodDetails.ChainID != p.chainID {
		return nil, fmt.Errorf("challenge chain id %d does not match configured chain_id %d", *request.MethodDetails.ChainID, p.chainID)
	}
	return amount, nil
}

func (p *policy) checkRecipient(recipient string) error {
	if len(p.recipients) == 0 {
		return nil
	}
	if _, ok := p.recipients[strings.ToLower(recipient)]; !ok {
		return fmt.Errorf("recipient %s is not in the allowlist", recipient)
	}
	return nil
}

// reserveBudget counts amount against the daily budget, rolling the
// accumulator over when the UTC day changes. Refund with refundBudget if the
// payment is not sent after all.
func (p *policy) reserveBudget(amount *big.Int) error {
	if p.dailyBudget == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	day := p.now().UTC().Format(time.DateOnly)
	if day != p.day {
		p.day = day
		p.spent = new(big.Int)
	}
	next := new(big.Int).Add(p.spent, amount)
	if next.Cmp(p.dailyBudget) > 0 {
		return fmt.Errorf("charge amount %s would exceed remaining daily budget %s", amount, new(big.Int).Sub(p.dailyBudget, p.spent))
	}
	p.spent = next
	return nil
}

// refundBudget returns a previously reserved amount to the daily budget.
func (p *policy) refundBudget(amount *big.Int) {
	if p.dailyBudget == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.spent.Sub(p.spent, amount)
	if p.spent.Sign() < 0 {
		p.spent = new(big.Int)
	}
}
