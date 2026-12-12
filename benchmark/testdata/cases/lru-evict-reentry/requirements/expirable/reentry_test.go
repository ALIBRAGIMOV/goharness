package expirable_test

import (
	"testing"
	"time"

	"github.com/hashicorp/golang-lru/v2/expirable"
)

// reentrant builds a cache whose eviction callback calls back into the cache.
func reentrant() *expirable.LRU[string, int] {
	var cache *expirable.LRU[string, int]
	cache = expirable.NewLRU(2, func(string, int) { cache.Len() }, time.Minute)
	return cache
}

// returns fails the evaluator when an operation does not come back, which is
// what an eviction callback blocked on the cache's own lock looks like.
func returns(t *testing.T, name string, operation func()) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		operation()
	}()
	select {
	case <-done:
	case <-time.After(2 * time.Second):
		t.Fatalf("%s did not return within 2s: its eviction callback called back into the cache and never got the lock", name)
	}
}

// An eviction callback may call back into the cache when Add evicts an entry.
//
//goharness:requirement LRU-REENTRY-ADD
//goharness:source https://github.com/hashicorp/golang-lru/issues/230
//goharness:change fix
func TestCallbackMayReenterOnAdd(t *testing.T) {
	cache := reentrant()
	cache.Add("a", 1)
	cache.Add("b", 2)
	returns(t, "Add", func() { cache.Add("c", 3) })
}

// An eviction callback may call back into the cache when Remove removes an
// entry.
//
//goharness:requirement LRU-REENTRY-REMOVE
//goharness:source https://github.com/hashicorp/golang-lru/issues/230
//goharness:change fix
func TestCallbackMayReenterOnRemove(t *testing.T) {
	cache := reentrant()
	cache.Add("a", 1)
	returns(t, "Remove", func() { cache.Remove("a") })
}

// An eviction callback may call back into the cache when Purge empties it.
//
//goharness:requirement LRU-REENTRY-PURGE
//goharness:source https://github.com/hashicorp/golang-lru/issues/230
//goharness:change fix
func TestCallbackMayReenterOnPurge(t *testing.T) {
	cache := reentrant()
	cache.Add("a", 1)
	returns(t, "Purge", func() { cache.Purge() })
}
