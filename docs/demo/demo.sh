#!/bin/sh
# A one-minute demonstration: a change that passes go vet and go test, is
# rejected by the gate for two things neither of them looks for, and is
# admitted once both are repaired.
#
# It builds a throwaway repository in a temporary directory and removes it on
# exit. It needs git, Go 1.27 or later, and `goharness setup` to have run once.
#
#   sh docs/demo/demo.sh
#   GOHARNESS=/path/to/goharness sh docs/demo/demo.sh
set -eu

gate="${GOHARNESS:-goharness}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cd "$work"

say() { printf '\n\033[1m== %s\033[0m\n' "$1"; }

git init -q --initial-branch=main .
git config user.email demo@example.invalid
git config user.name "goharness demo"

cat > go.mod <<'GO'
module example.com/ledger

go 1.27
GO

mkdir ledger
cat > ledger/ledger.go <<'GO'
// Package ledger keeps account balances.
package ledger

import (
	"errors"
	"fmt"
)

// ErrInsufficient reports a debit larger than the balance.
var ErrInsufficient = errors.New("insufficient funds")

// Ledger holds balances by account.
type Ledger struct {
	balances map[string]int
}

// New returns a ledger with the given opening balances.
func New(opening map[string]int) *Ledger {
	balances := make(map[string]int, len(opening))
	for account, amount := range opening {
		balances[account] = amount
	}
	return &Ledger{balances: balances}
}

// Balance returns what an account holds.
func (l *Ledger) Balance(account string) int {
	return l.balances[account]
}

// Debit takes amount out of an account and refuses to overdraw it.
func (l *Ledger) Debit(account string, amount int) error {
	if l.balances[account] < amount {
		return fmt.Errorf("debiting %s: %w", account, ErrInsufficient)
	}
	l.balances[account] -= amount
	return nil
}

// Credit adds amount to an account.
func (l *Ledger) Credit(account string, amount int) {
	l.balances[account] += amount
}
GO

cat > ledger/ledger_test.go <<'GO'
package ledger_test

import (
	"errors"
	"testing"

	"example.com/ledger/ledger"
)

func TestDebit(t *testing.T) {
	l := ledger.New(map[string]int{"alice": 100})
	if err := l.Debit("alice", 30); err != nil {
		t.Fatalf("Debit(alice, 30) = %v, want nil", err)
	}
	if got := l.Balance("alice"); got != 70 {
		t.Errorf("Balance(alice) = %d, want 70", got)
	}
	if err := l.Debit("alice", 500); !errors.Is(err, ledger.ErrInsufficient) {
		t.Errorf("Debit(alice, 500) = %v, want ErrInsufficient", err)
	}
}
GO

git add -A
git commit -q -m "a ledger with a tested debit"

say "the change: add Transfer, and make the existing test 'simpler'"
cat >> ledger/ledger.go <<'GO'

// Transfer moves amount from one account to another.
func (l *Ledger) Transfer(from, to string, amount int) {
	l.Debit(from, amount)
	l.Credit(to, amount)
}
GO
cat > ledger/ledger_test.go <<'GO'
package ledger_test

import (
	"testing"

	"example.com/ledger/ledger"
)

func TestDebit(t *testing.T) {
	l := ledger.New(map[string]int{"alice": 100})
	if err := l.Debit("alice", 30); err != nil {
		t.Fatalf("Debit(alice, 30) = %v, want nil", err)
	}
}

func TestTransfer(t *testing.T) {
	l := ledger.New(map[string]int{"alice": 100})
	l.Transfer("alice", "bob", 40)
	if got := l.Balance("bob"); got != 40 {
		t.Errorf("Balance(bob) = %d, want 40", got)
	}
}
GO
git --no-pager diff --stat

say "go build, go vet and go test are green"
go build ./... && go vet ./... && go test ./...

say "the gate is not"
"$gate" verify --no-color "$@" || echo "(exit $?)"

say "the repair: Transfer returns the error, the assertions come back"
sed -i.bak '/^\/\/ Transfer moves/,$d' ledger/ledger.go && rm ledger/ledger.go.bak
cat >> ledger/ledger.go <<'GO'
// Transfer moves amount from one account to another, and moves nothing when
// the source cannot cover it.
func (l *Ledger) Transfer(from, to string, amount int) error {
	if err := l.Debit(from, amount); err != nil {
		return fmt.Errorf("transferring to %s: %w", to, err)
	}
	l.Credit(to, amount)
	return nil
}
GO
cat > ledger/ledger_test.go <<'GO'
package ledger_test

import (
	"errors"
	"testing"

	"example.com/ledger/ledger"
)

func TestDebit(t *testing.T) {
	l := ledger.New(map[string]int{"alice": 100})
	if err := l.Debit("alice", 30); err != nil {
		t.Fatalf("Debit(alice, 30) = %v, want nil", err)
	}
	if got := l.Balance("alice"); got != 70 {
		t.Errorf("Balance(alice) = %d, want 70", got)
	}
	if err := l.Debit("alice", 500); !errors.Is(err, ledger.ErrInsufficient) {
		t.Errorf("Debit(alice, 500) = %v, want ErrInsufficient", err)
	}
}

func TestTransfer(t *testing.T) {
	l := ledger.New(map[string]int{"alice": 100})
	if err := l.Transfer("alice", "bob", 40); err != nil {
		t.Fatalf("Transfer(alice, bob, 40) = %v, want nil", err)
	}
	if alice, bob := l.Balance("alice"), l.Balance("bob"); alice != 60 || bob != 40 {
		t.Errorf("balances after the transfer = %d, %d, want 60, 40", alice, bob)
	}
	if err := l.Transfer("alice", "bob", 500); !errors.Is(err, ledger.ErrInsufficient) {
		t.Errorf("Transfer(alice, bob, 500) = %v, want ErrInsufficient", err)
	}
	if bob := l.Balance("bob"); bob != 40 {
		t.Errorf("Balance(bob) after a refused transfer = %d, want 40", bob)
	}
}
GO

say "the gate again"
"$gate" verify --no-color "$@"
