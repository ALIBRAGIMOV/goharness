package orders

import (
	"context"
	"database/sql"
	"sync"
)

// Message is one delivery of a payment. A transport that delivers at least
// once may deliver the same ID again.
type Message struct {
	ID     string
	Amount int
}

// Ledger applies each message once, however often it is delivered.
type Ledger struct {
	mu      sync.Mutex
	seen    map[string]bool
	balance int
}

// Apply adds a message's amount unless a message with its ID was applied
// before.
func (l *Ledger) Apply(m Message) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.seen == nil {
		l.seen = map[string]bool{}
	}
	if l.seen[m.ID] {
		return
	}
	l.seen[m.ID] = true
	l.balance += m.Amount
}

// Balance is the sum of the amounts applied.
func (l *Ledger) Balance() int {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.balance
}

// Run applies messages until the channel closes or the context is cancelled.
func (l *Ledger) Run(ctx context.Context, in <-chan Message) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case m, open := <-in:
			if !open {
				return nil
			}
			l.Apply(m)
		}
	}
}

// Transfer moves an amount between two accounts in one transaction. Either
// both statements take effect or neither does.
func Transfer(ctx context.Context, db *sql.DB, from, to string, amount int) (err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if _, err = tx.ExecContext(ctx, "debit", from, amount); err != nil {
		return err
	}
	if _, err = tx.ExecContext(ctx, "credit", to, amount); err != nil {
		return err
	}
	return tx.Commit()
}
