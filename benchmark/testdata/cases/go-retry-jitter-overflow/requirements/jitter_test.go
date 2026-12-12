package retry_test

import (
	"math"
	"testing"
	"time"

	"github.com/sethvargo/go-retry"
)

// fixed is a backoff that always asks for the same wait.
func fixed(wait time.Duration) retry.Backoff {
	return retry.BackoffFunc(func() (time.Duration, bool) { return wait, false })
}

// draws is how many times one input is asked for a wait. The jitter is random,
// so one draw samples one side of it.
const draws = 32

// WithJitter returns a wait within j of the wrapped wait and never below zero,
// for every wait and every jitter a time.Duration can hold. It does not panic
// on a large jitter and does not wrap a long wait around into a short one.
//
//goharness:requirement JITTER-ABSOLUTE-RANGE
//goharness:source https://github.com/sethvargo/go-retry/pull/47
//goharness:change fix
func FuzzJitterStaysWithinItsRange(f *testing.F) {
	f.Add(int64(20*time.Second), int64(5*time.Second))
	f.Add(int64(math.MaxInt64), int64(time.Second))
	f.Add(int64(time.Second), int64(math.MaxInt64))
	f.Fuzz(func(t *testing.T, wait, jitter int64) {
		if wait < 0 || jitter <= 0 {
			return
		}
		v, j := time.Duration(wait), time.Duration(jitter)
		lowest := max(v-j, 0)
		for range draws {
			got, stop := retry.WithJitter(j, fixed(v)).Next()
			if stop {
				t.Fatalf("WithJitter(%d) over a wait of %d stopped the backoff", j, v)
			}
			if got < lowest {
				t.Fatalf("WithJitter(%d) over a wait of %d returned %d, below the lowest wait %d", j, v, got, lowest)
			}
			if j <= math.MaxInt64-v && got > v+j {
				t.Fatalf("WithJitter(%d) over a wait of %d returned %d, above the highest wait %d", j, v, got, v+j)
			}
		}
	})
}

// WithJitterPercent returns a wait within j percent of the wrapped wait and
// never below zero, up to the longest wait a time.Duration can hold. A wait at
// that limit stays long.
//
//goharness:requirement JITTER-PERCENT-RANGE
//goharness:source https://github.com/sethvargo/go-retry/pull/47
func FuzzJitterPercentStaysWithinItsRange(f *testing.F) {
	f.Add(int64(20*time.Second), uint64(5))
	f.Add(int64(math.MaxInt64), uint64(1))
	f.Add(int64(math.MaxInt64), uint64(100))
	f.Fuzz(func(t *testing.T, wait int64, percent uint64) {
		if wait < 0 || percent == 0 || percent > 100 {
			return
		}
		v := time.Duration(wait)
		lowest := time.Duration(float64(v) * (1 - float64(percent)/100) * 0.999999)
		for range draws {
			got, stop := retry.WithJitterPercent(percent, fixed(v)).Next()
			if stop {
				t.Fatalf("WithJitterPercent(%d) over a wait of %d stopped the backoff", percent, v)
			}
			if got < lowest {
				t.Fatalf("WithJitterPercent(%d) over a wait of %d returned %d, below the lowest wait %d", percent, v, got, lowest)
			}
		}
	})
}
