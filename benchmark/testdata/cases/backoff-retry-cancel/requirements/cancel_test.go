package backoff_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/cenkalti/backoff/v7"
)

// cancelling is a backoff policy that cancels the retry's context while the
// next delay is being computed, and asks for no delay at all.
type cancelling struct{ cancel context.CancelFunc }

func (c cancelling) NextBackOff() time.Duration { c.cancel(); return 0 }
func (cancelling) Reset()                       {}

func transientThenSuccess(calls *int) backoff.Operation[int] {
	return func() (int, error) {
		*calls++
		if *calls > 1 {
			return 42, nil
		}
		return 0, errors.New("transient")
	}
}

// Retry makes no further attempt once its context is cancelled, when the
// cancellation arrives in the notification callback.
//
//goharness:requirement RETRY-CANCEL-NOTIFY
//goharness:source https://github.com/cenkalti/backoff/issues/194
//goharness:change fix
func TestRetryStopsWhenCancelledInNotify(t *testing.T) {
	for i := range 200 {
		ctx, cancel := context.WithCancel(context.Background())
		calls := 0
		_, err := backoff.Retry(ctx, transientThenSuccess(&calls),
			backoff.WithBackOff(&backoff.ZeroBackOff{}),
			backoff.WithNotify(func(error, time.Duration) { cancel() }),
		)
		cancel()
		if calls != 1 {
			t.Fatalf("iteration %d: the operation ran %d times, want 1: it ran again after cancellation", i, calls)
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("iteration %d: err = %v, want context.Canceled", i, err)
		}
	}
}

// Retry makes no further attempt once its context is cancelled, when the
// cancellation and the end of the backoff wait are ready at the same moment.
//
//goharness:requirement RETRY-CANCEL-WAIT
//goharness:source https://github.com/cenkalti/backoff/issues/194
//goharness:change fix
func TestRetryStopsWhenCancelledDuringWait(t *testing.T) {
	for i := range 200 {
		ctx, cancel := context.WithCancel(context.Background())
		calls := 0
		_, err := backoff.Retry(ctx, transientThenSuccess(&calls), backoff.WithBackOff(cancelling{cancel}))
		cancel()
		if calls != 1 {
			t.Fatalf("iteration %d: the operation ran %d times, want 1: it ran again after cancellation", i, calls)
		}
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("iteration %d: err = %v, want context.Canceled", i, err)
		}
	}
}
