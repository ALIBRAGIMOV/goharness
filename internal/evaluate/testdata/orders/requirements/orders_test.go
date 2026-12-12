package orders_test

import (
	"context"
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"example.com/orders"
)

func client(transport *scripted, attempts int, backoff time.Duration) *orders.Client {
	return &orders.Client{
		HTTP: &http.Client{Transport: transport}, BaseURL: "http://orders.invalid",
		Attempts: attempts, Backoff: backoff,
	}
}

// A server error is retried, and a later success is returned.
//
//goharness:requirement CLIENT-RETRIES-SERVER-ERRORS
func TestRetriesServerErrorsThenSucceeds(t *testing.T) {
	transport := &scripted{answers: []any{503, 503, 200}}
	if _, err := client(transport, 5, 0).Status(background, "7"); err != nil {
		t.Fatalf("Status: %v, want the third answer", err)
	}
	if got := transport.seen(); got != 3 {
		t.Fatalf("requests = %d, want 3: two retried and one answered", got)
	}
}

// A transport failure is retried like a server error.
//
//goharness:requirement CLIENT-RETRIES-TRANSPORT
func TestRetriesATransportFailure(t *testing.T) {
	transport := &scripted{answers: []any{errConnection, 200}}
	if _, err := client(transport, 3, 0).Status(background, "7"); err != nil {
		t.Fatalf("Status: %v, want the second answer", err)
	}
}

// Retrying stops after the configured number of attempts and reports the last
// failure.
//
//goharness:requirement CLIENT-RETRY-IS-BOUNDED
func TestGivesUpAfterItsAttempts(t *testing.T) {
	transport := &scripted{answers: []any{503}}
	_, err := client(transport, 4, 0).Status(background, "7")
	if err == nil {
		t.Fatal("Status returned no error from a server that never recovers")
	}
	if got := transport.seen(); got != 4 {
		t.Fatalf("requests = %d, want exactly the 4 attempts allowed", got)
	}
}

// An answer that will not change on a second try is not retried.
//
//goharness:requirement CLIENT-DOES-NOT-RETRY-CLIENT-ERRORS
func TestDoesNotRetryAClientError(t *testing.T) {
	transport := &scripted{answers: []any{404}}
	if _, err := client(transport, 4, 0).Status(background, "7"); err == nil {
		t.Fatal("Status returned no error for a missing order")
	}
	if got := transport.seen(); got != 1 {
		t.Fatalf("requests = %d, want 1: a 404 is final", got)
	}
}

// A context cancelled during the wait between attempts ends the call without
// another attempt, however long the wait was going to be.
//
//goharness:requirement CLIENT-CANCEL-ENDS-BACKOFF
func TestCancellationEndsTheBackoff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		transport := &scripted{answers: []any{503}}
		transport.onFirst = func() { time.AfterFunc(time.Minute, cancel) }
		started := time.Now()
		_, err := client(transport, 5, time.Hour).Status(ctx, "7")
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
		if got := transport.seen(); got != 1 {
			t.Fatalf("requests = %d, want 1: none after cancellation", got)
		}
		if waited := time.Since(started); waited != time.Minute {
			t.Fatalf("returned after %s, want the minute at which the context was cancelled", waited)
		}
	})
}

// A message delivered more than once has the effect of one delivery: for any
// sequence of deliveries the balance is the sum over distinct message IDs.
//
//goharness:requirement LEDGER-DUPLICATES-HAVE-ONE-EFFECT
func FuzzDuplicateDeliveryHasOneEffect(f *testing.F) {
	f.Add([]byte{1, 2, 3})
	f.Fuzz(func(t *testing.T, deliveries []byte) {
		var ledger orders.Ledger
		want := 0
		distinct := map[byte]bool{}
		for _, b := range deliveries {
			id := b % 8
			ledger.Apply(orders.Message{ID: string(rune('a' + id)), Amount: int(id) + 1})
			if !distinct[id] {
				distinct[id] = true
				want += int(id) + 1
			}
		}
		if got := ledger.Balance(); got != want {
			t.Fatalf("balance after %d deliveries of %d distinct message(s) = %d, want %d", len(deliveries), len(distinct), got, want)
		}
	})
}

// A transfer whose second statement fails leaves nothing behind: it is rolled
// back and the failure is returned.
//
//goharness:requirement TRANSFER-ROLLS-BACK-A-PARTIAL-WRITE
func TestAFailedCreditRollsTheTransferBack(t *testing.T) {
	s := &store{failExec: 2}
	err := orders.Transfer(background, openStore("orders-credit-fails", s), "alice", "bob", 5)
	if !errors.Is(err, errStore) {
		t.Fatalf("err = %v, want the store's failure", err)
	}
	if s.rolledBack != 1 || len(s.committed) != 0 {
		t.Fatalf("rolled back %d time(s), committed [%s]; want one rollback and nothing committed", s.rolledBack, joined(s.committed))
	}
}

// A transfer whose commit fails reports the failure instead of success.
//
//goharness:requirement TRANSFER-REPORTS-A-FAILED-COMMIT
func TestAFailedCommitIsReported(t *testing.T) {
	s := &store{failCommit: true}
	if err := orders.Transfer(background, openStore("orders-commit-fails", s), "alice", "bob", 5); !errors.Is(err, errStore) {
		t.Fatalf("err = %v, want the store's failure", err)
	}
	if len(s.committed) != 0 {
		t.Fatalf("committed [%s] after a failed commit", joined(s.committed))
	}
}

// A worker stops when its context is cancelled and leaves no goroutine
// behind.
//
//goharness:requirement WORKER-STOPS-ON-CANCEL
func TestTheWorkerStopsOnCancel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		var ledger orders.Ledger
		in := make(chan orders.Message)
		done := make(chan error, 1)
		go func() { done <- ledger.Run(ctx, in) }()
		in <- orders.Message{ID: "a", Amount: 3}
		cancel()
		synctest.Wait()
		select {
		case err := <-done:
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("Run returned %v, want context.Canceled", err)
			}
		default:
			t.Fatal("the worker is still running after its context was cancelled")
		}
		if got := ledger.Balance(); got != 3 {
			t.Fatalf("balance = %d, want the one message applied before the cancellation", got)
		}
	})
}
