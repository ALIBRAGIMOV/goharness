package flow_test

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/analyze"
	"github.com/ALIBRAGIMOV/goharness/internal/flow"
	"github.com/ALIBRAGIMOV/goharness/internal/policy"
	"github.com/ALIBRAGIMOV/goharness/internal/tool"
)

// labelled is one file of functions whose names say what is true of them. A
// name that begins with Leaks holds an acquisition that reaches a return
// unreleased; every other function either releases what it acquires on every
// path or hands it on.
const labelled = `package store

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"sync"
)

func CreatesOnceAndKeepsTheWinner(dir *os.Root) error {
	f, err := dir.OpenFile("key", os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if errors.Is(err, fs.ErrExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return f.Close()
}

func ToleratesAPathErrorByAs(name string) error {
	f, err := os.Open(name)
	var missing *fs.PathError
	if errors.As(err, &missing) {
		return nil
	}
	if err != nil {
		return err
	}
	return f.Close()
}

func ToleratesAPathErrorByAsType(name string) error {
	f, err := os.Open(name)
	if _, ok := errors.AsType[*fs.PathError](err); ok {
		return nil
	}
	if err != nil {
		return err
	}
	return f.Close()
}

func ToleratesAMissingFile(name string) error {
	f, err := os.Open(name)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return f.Close()
}

func LeaksFileWhenTheErrorIsNotTheExpectedOne(name string) error {
	f, err := os.Create(name)
	if !errors.Is(err, fs.ErrExist) {
		return err
	}
	return f.Close()
}

func LeaksTransactionOnTheErrorPath(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE a SET b = 1"); err != nil {
		return err
	}
	return tx.Commit()
}

func LeaksTransactionEverywhere(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	_, err = tx.ExecContext(ctx, "UPDATE a SET b = 1")
	return err
}

func RollsBackByDefer(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE a SET b = 1"); err != nil {
		return err
	}
	return tx.Commit()
}

func RollsBackInADeferredLiteral(ctx context.Context, db *sql.DB) (err error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			_ = tx.Rollback()
		}
	}()
	if _, err = tx.ExecContext(ctx, "UPDATE a SET b = 1"); err != nil {
		return err
	}
	return tx.Commit()
}

func RollsBackOnEachPath(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, "UPDATE a SET b = 1"); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func HandsTheTransactionToItsCaller(ctx context.Context, db *sql.DB) (*sql.Tx, error) {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	return tx, nil
}

func HandsTheTransactionToAHelper(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	return finish(tx)
}

func finish(tx *sql.Tx) error { return tx.Commit() }

type span struct{}

func (span) Begin() span { return span{} }

// BeginsSomethingThatIsNotATransaction calls a method named Begin on a type
// that can be neither committed nor rolled back.
func BeginsSomethingThatIsNotATransaction() {
	s := span{}
	s.Begin()
}

type counter struct {
	mu sync.Mutex
	n  int
}

func (c *counter) LeaksLockOnTheEarlyReturn(limit int) bool {
	c.mu.Lock()
	if c.n >= limit {
		return false
	}
	c.n++
	c.mu.Unlock()
	return true
}

func (c *counter) UnlocksByDefer() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n++
}

func (c *counter) UnlocksInADeferredLiteral() {
	c.mu.Lock()
	defer func() { c.mu.Unlock() }()
	c.n++
}

func (c *counter) takesTheLockForItsCaller() { c.mu.Lock() }

func (c *counter) YieldsTheLockItWasCalledWith(work func()) {
	c.mu.Unlock()
	work()
	c.mu.Lock()
}

type session struct {
	state sync.RWMutex
	open  bool
}

// acquireForTheSession returns holding the lock on success, by design: release
// below is its other half, and the pair is a protocol across functions.
func (s *session) acquireForTheSession() bool {
	s.state.RLock()
	if !s.open {
		s.state.RUnlock()
		return false
	}
	return true
}

func (s *session) release() { s.state.RUnlock() }

// CommitsWhatItBeganIfItBegan tests the transaction itself for nil instead of
// the error beside it.
func CommitsWhatItBeganIfItBegan(ctx context.Context, db *sql.DB) error {
	tx, err := db.BeginTx(ctx, nil)
	if tx != nil {
		err = tx.Commit()
	}
	return err
}

func LocksEachOfMany(all []*sync.Mutex) {
	for _, m := range all {
		m.Lock()
	}
}

func LeaksFileOnTheErrorPath(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, 8)
	if _, err := f.Read(buf); err != nil {
		return nil, err
	}
	return buf, f.Close()
}

// ClosesOnEachPathWithANamedError keeps its error in a variable a deferred
// literal also writes, so the test of the open's error reads it from memory.
func ClosesOnEachPathWithANamedError(name string) (err error) {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			err = os.ErrInvalid
		}
	}()
	if _, err := f.Stat(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func ClosesByDefer(name string) ([]byte, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, 8)
	_, err = f.Read(buf)
	return buf, err
}
`

func writeModule(t *testing.T) string {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for rel, content := range map[string]string{
		"go.mod":         "module example.com/labelled\n\ngo 1.26\n",
		"store/store.go": labelled,
	} {
		name := filepath.Join(root, filepath.FromSlash(rel))
		if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(name, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

// TestOnlyTheFunctionsLabelledAsLeaksAreReported holds both directions at
// once: every labelled leak is found, and nothing else in the file is.
func TestOnlyTheFunctionsLabelledAsLeaksAreReported(t *testing.T) {
	root := writeModule(t)
	result, err := flow.Analyze(t.Context(), root, []string{"./..."}, tool.VerificationEnv(nil))
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	got := map[string]flow.Finding{}
	for _, f := range result.Findings {
		got[f.Function] = f
	}
	want := map[string]string{
		"LeaksTransactionOnTheErrorPath": flow.KindTransaction,
		"LeaksTransactionEverywhere":     flow.KindTransaction,
		"LeaksLockOnTheEarlyReturn":      flow.KindLock,
		"LeaksFileOnTheErrorPath":        flow.KindFile,
		// The negation is the trap: an error that is not the expected one
		// includes no error at all, and then the file is open.
		"LeaksFileWhenTheErrorIsNotTheExpectedOne": flow.KindFile,
	}
	for function, kind := range want {
		finding, found := got[function]
		if !found || finding.Kind != kind {
			t.Errorf("%s: finding = %+v, want a leaked %s", function, finding, kind)
		}
	}
	for function, finding := range got {
		if _, labelledLeak := want[function]; !labelledLeak {
			t.Errorf("%s is reported (%s) and is not a leak", function, finding.Message())
		}
	}
	if f := got["LeaksTransactionOnTheErrorPath"]; f.Never || !strings.Contains(f.Message(), "other paths through") {
		t.Errorf("the partial leak reads %q, want it to say other paths release it", f.Message())
	}
	if f := got["LeaksTransactionEverywhere"]; !f.Never {
		t.Errorf("the total leak reads %q, want it to say nothing releases it", f.Message())
	}

	stats := result.Stats
	if stats.Leaked != len(want) || stats.Untracked != 1 || stats.HandedOn < 4 || stats.Skipped != 0 {
		t.Errorf("stats = %+v, want %d leaked, the one lock in a loop untracked, at least four handed on, none skipped",
			stats, len(want))
	}
	if stats.Tracked != stats.Leaked+stats.Released {
		t.Errorf("tracked %d is not leaked %d plus released %d", stats.Tracked, stats.Leaked, stats.Released)
	}
}

// TestTheSyntacticRuleMissesAndMisfiresWhereThePathAnalysisDoesNot is the
// comparison that justifies the analysis: over the same labelled file, the rule
// that looks for the names Begin, Commit and Rollback misses the leak on one
// path, because the function does commit on another, and reports a method
// named Begin on a type that is no transaction.
func TestTheSyntacticRuleMissesAndMisfiresWhereThePathAnalysisDoesNot(t *testing.T) {
	root := writeModule(t)
	scope, err := analyze.Parse(t.Context(), os.DirFS(root), []string{"store/store.go"})
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	findings, err := scope.Scan(t.Context(), analyze.Options{Persistence: true})
	if err != nil {
		t.Fatalf("Scan: %v", err)
	}
	var syntactic []int
	for _, f := range findings {
		if f.RuleID == policy.RuleTxNotResolved {
			syntactic = append(syntactic, f.Line)
		}
	}
	lineOf := func(marker string) int {
		before, _, found := strings.Cut(labelled, marker)
		if !found {
			t.Fatalf("the labelled file has no %q", marker)
		}
		return strings.Count(before, "\n") + 1
	}
	partial := lineOf("tx, err := db.BeginTx(ctx, nil)")
	lookalike := lineOf("\ts.Begin()")
	if slices.Contains(syntactic, partial) {
		t.Errorf("the syntactic rule reports line %d: the comparison below no longer shows what it misses", partial)
	}
	if !slices.Contains(syntactic, lookalike) {
		t.Errorf("the syntactic rule does not report line %d: the comparison no longer shows where it misfires", lookalike)
	}

	result, err := flow.Analyze(t.Context(), root, []string{"./..."}, tool.VerificationEnv(nil))
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	var semantic []int
	for _, f := range result.Findings {
		if f.Kind == flow.KindTransaction {
			semantic = append(semantic, f.Line)
		}
	}
	if !slices.Contains(semantic, partial) || slices.Contains(semantic, lookalike) {
		t.Errorf("path analysis reports lines %v, want the partial leak at %d and not the lookalike at %d",
			semantic, partial, lookalike)
	}
}

func TestAPackageThatDoesNotTypeCheckIsSkippedAndCounted(t *testing.T) {
	root := writeModule(t)
	clean, err := flow.Analyze(t.Context(), root, []string{"./..."}, tool.VerificationEnv(nil))
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	broken := filepath.Join(root, "broken", "broken.go")
	if err := os.MkdirAll(filepath.Dir(broken), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(broken, []byte("package broken\n\nfunc F() int { return undefined }\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	result, err := flow.Analyze(t.Context(), root, []string{"./..."}, tool.VerificationEnv(nil))
	if err != nil {
		t.Fatalf("Analyze: %v", err)
	}
	if result.Stats.Skipped != 1 || result.Stats.Leaked != clean.Stats.Leaked {
		t.Errorf("stats = %+v, want the broken package skipped and the rest analysed as before (%+v)", result.Stats, clean.Stats)
	}
}
