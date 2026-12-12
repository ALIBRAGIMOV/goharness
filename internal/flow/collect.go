package flow

import (
	"go/types"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// collect finds the acquisitions in one function and what the function does
// with each acquired value.
func collect(fn *ssa.Function, stats *Stats) []*obligation {
	var out []*obligation
	for _, block := range fn.Blocks {
		for _, instr := range block.Instrs {
			call, ok := instr.(*ssa.Call)
			if !ok {
				continue
			}
			if o := valueObligation(call); o != nil {
				out = append(out, o)
				continue
			}
			if o, untracked := lockObligation(fn, call); o != nil {
				out = append(out, o)
			} else if untracked {
				stats.Untracked++
			}
		}
	}
	return out
}

// valueObligation recognises a call that returns something its caller has to
// release: a transaction, or a file.
//
// A transaction is recognised by two things together: the call is named
// Begin-something, and what it returns can be committed and rolled back. The
// type alone is not enough, because a function that fetches the transaction
// already in progress returns the same type and owes nothing; the name alone is
// not enough, because many things begin. A file is recognised by the function
// that opened it.
func valueObligation(call *ssa.Call) *obligation {
	kind, releases := "", []string(nil)
	results := resultTypes(call)
	switch {
	case len(results) > 0 && strings.HasPrefix(calleeName(call.Common()), "Begin") &&
		hasMethods(results[0], "Commit", "Rollback"):
		kind, releases = KindTransaction, []string{"Commit", "Rollback"}
	case opensFile(call):
		kind, releases = KindFile, []string{"Close"}
	default:
		return nil
	}
	o := &obligation{kind: kind, site: call, effects: map[ssa.Instruction]effect{call: effectAcquire}, mustRelease: true}
	value := ssa.Value(call)
	if len(results) > 1 {
		value = nil
		for _, ref := range *call.Referrers() {
			extract, ok := ref.(*ssa.Extract)
			switch {
			case !ok:
			case extract.Index == 0:
				value = extract
			case extract.Index == len(results)-1 && isErrorType(results[extract.Index]):
				o.failed = failureValues(extract)
			}
		}
	}
	if value == nil {
		// The result was discarded at the call, so nothing can release it.
		return o
	}
	follow(o, value, releases)
	return o
}

// failureValues are the values a test of the acquisition's error may read: the
// error result, and each load of a variable it is stored in before that
// variable is written again in the same block.
//
// The second half is for the function whose error is a named result that a
// deferred literal also assigns. There the error lives in memory, the test
// reads it back, and without this the failing branch looks like a path that
// acquired the value and dropped it.
func failureValues(failed *ssa.Extract) map[ssa.Value]bool {
	out := map[ssa.Value]bool{failed: true}
	for _, ref := range *failed.Referrers() {
		store, ok := ref.(*ssa.Store)
		if !ok || store.Val != ssa.Value(failed) {
			continue
		}
		after := false
		for _, instr := range store.Block().Instrs {
			switch x := instr.(type) {
			case *ssa.Store:
				if x == store {
					after = true
				} else if after && x.Addr == store.Addr {
					after = false
				}
			case *ssa.UnOp:
				if after && x.X == store.Addr {
					out[x] = true
				}
			}
		}
	}
	return out
}

// calleeName is the name of the function or method a call resolves to, empty
// for a call through a function value.
func calleeName(common *ssa.CallCommon) string {
	if common.IsInvoke() {
		return common.Method.Name()
	}
	if callee := common.StaticCallee(); callee != nil {
		return callee.Name()
	}
	return ""
}

func resultTypes(call *ssa.Call) []types.Type {
	results := call.Common().Signature().Results()
	out := make([]types.Type, 0, results.Len())
	for v := range results.Variables() {
		out = append(out, v.Type())
	}
	return out
}

func isErrorType(t types.Type) bool {
	return types.Identical(t, types.Universe.Lookup("error").Type())
}

func opensFile(call *ssa.Call) bool {
	callee := call.Common().StaticCallee()
	if callee == nil || callee.Pkg == nil || callee.Pkg.Pkg.Path() != "os" {
		return false
	}
	return slices.Contains([]string{"Open", "Create", "OpenFile", "CreateTemp"}, callee.Name())
}

// follow records what each use of an acquired value does to its obligation,
// through every value that is the same value under another type.
//
// The rule for a use nobody recognises is that the value has been handed on.
// It is the conservative choice for an analysis that reports leaks: letting go
// costs a finding, while holding on to a value that was in fact given away
// would cost a false one.
func follow(o *obligation, origin ssa.Value, releases []string) {
	seen := map[ssa.Value]bool{origin: true}
	o.values = seen
	queue := []ssa.Value{origin}
	for len(queue) > 0 {
		value := queue[0]
		queue = queue[1:]
		for _, ref := range *value.Referrers() {
			switch use := ref.(type) {
			case *ssa.Phi, *ssa.ChangeType, *ssa.ChangeInterface, *ssa.MakeInterface, *ssa.TypeAssert:
				if alias, isValue := ref.(ssa.Value); isValue && !seen[alias] {
					seen[alias] = true
					queue = append(queue, alias)
				}
			case *ssa.Extract, *ssa.DebugRef, *ssa.BinOp, *ssa.If, *ssa.FieldAddr, *ssa.Field, *ssa.UnOp:
				// Reading the value, comparing it or selecting from it leaves the
				// obligation where it was.
			case *ssa.Call:
				record(o, use, callEffect(use.Common(), value, releases, effectRelease))
			case *ssa.Defer:
				record(o, use, callEffect(use.Common(), value, releases, effectDefer))
			case *ssa.MakeClosure:
				closureEffect(o, use, value, releases)
			default:
				record(o, ref, effectHandOn)
			}
		}
	}
}

// record sets an instruction's effect, never weakening one already known: an
// instruction that hands the value on does so whatever else it does with it.
func record(o *obligation, instr ssa.Instruction, e effect) {
	if e == effectNone || o.effects[instr] == effectHandOn {
		return
	}
	o.effects[instr] = e
}

// callEffect decides what a call does to a value it mentions. A release method
// called on the value releases it; any other method called on it merely uses
// it; the value passed as an argument is handed to the callee.
func callEffect(common *ssa.CallCommon, value ssa.Value, releases []string, release effect) effect {
	if common.IsInvoke() {
		if common.Value == value {
			if slices.Contains(releases, common.Method.Name()) {
				return release
			}
			if !slices.Contains(common.Args, value) {
				return effectNone
			}
		}
		return effectHandOn
	}
	callee := common.StaticCallee()
	receiver := callee != nil && callee.Signature.Recv() != nil && len(common.Args) > 0 && common.Args[0] == value
	if receiver && !slices.Contains(common.Args[1:], value) {
		if slices.Contains(releases, callee.Name()) {
			return release
		}
		return effectNone
	}
	return effectHandOn
}

// closureEffect handles a function literal that captures the value. The one
// shape that is understood is the deferred literal that releases it, which is
// how a rollback is usually written; any other capture hands the value on.
func closureEffect(o *obligation, closure *ssa.MakeClosure, value ssa.Value, releases []string) {
	fn, ok := closure.Fn.(*ssa.Function)
	if !ok {
		record(o, closure, effectHandOn)
		return
	}
	releasesCaptured := false
	for i, binding := range closure.Bindings {
		if binding != value || i >= len(fn.FreeVars) {
			continue
		}
		releasesCaptured = releasesCaptured || releasesFreeVar(fn, fn.FreeVars[i], releases)
	}
	deferred := false
	for _, ref := range *closure.Referrers() {
		if d, isDefer := ref.(*ssa.Defer); isDefer && d.Common().Value == closure {
			if releasesCaptured {
				record(o, d, effectDefer)
				deferred = true
			}
		}
	}
	if !deferred {
		record(o, closure, effectHandOn)
	}
}

// releasesFreeVar reports whether a function literal calls a release method on
// one of the variables it captured. A captured variable is a pointer to the
// outer one, so the receiver is a load from it.
func releasesFreeVar(fn *ssa.Function, captured *ssa.FreeVar, releases []string) bool {
	for _, block := range fn.Blocks {
		for _, instr := range block.Instrs {
			call, ok := instr.(ssa.CallInstruction)
			if !ok {
				continue
			}
			common := call.Common()
			receiver := common.Value
			name := ""
			switch {
			case common.IsInvoke():
				name = common.Method.Name()
			case common.StaticCallee() != nil && len(common.Args) > 0:
				receiver, name = common.Args[0], common.StaticCallee().Name()
			}
			if slices.Contains(releases, name) && loadsFrom(receiver, captured) {
				return true
			}
		}
	}
	return false
}

func loadsFrom(v ssa.Value, captured *ssa.FreeVar) bool {
	if v == captured {
		return true
	}
	load, ok := v.(*ssa.UnOp)
	return ok && load.X == captured
}

// lockObligation recognises a sync.Mutex or sync.RWMutex being locked and
// pairs it with the unlocks of the same lock in the same function. untracked
// reports a lock call whose receiver the analysis cannot name.
func lockObligation(fn *ssa.Function, call *ssa.Call) (o *obligation, untracked bool) {
	unlock, isLock := lockMethods()[syncMethod(call.Common())]
	if !isLock {
		return nil, false
	}
	key := keyOf(call.Common().Args[0])
	if key == "" {
		return nil, true
	}
	o = &obligation{
		kind: KindLock, site: call, lock: lockObject(call.Common().Args[0]),
		effects: map[ssa.Instruction]effect{call: effectAcquire},
	}
	for _, block := range fn.Blocks {
		for _, instr := range block.Instrs {
			other, ok := instr.(ssa.CallInstruction)
			if !ok || other == ssa.CallInstruction(call) {
				continue
			}
			common := other.Common()
			switch {
			case syncMethod(common) == unlock && keyOf(common.Args[0]) == key:
				if _, deferred := instr.(*ssa.Defer); deferred {
					o.effects[instr] = effectDefer
				} else {
					o.effects[instr] = effectRelease
				}
			case syncMethod(common) == syncMethod(call.Common()) && keyOf(common.Args[0]) == key:
				// The same lock taken again later starts its own obligation; for
				// this one it changes nothing.
			case deferredUnlock(instr, unlock, key):
				o.effects[instr] = effectDefer
			}
		}
	}
	return o, false
}

// lockMethods maps each acquiring method of the sync package to the method
// that releases what it took.
func lockMethods() map[string]string {
	return map[string]string{
		"(*sync.Mutex).Lock":    "(*sync.Mutex).Unlock",
		"(*sync.RWMutex).Lock":  "(*sync.RWMutex).Unlock",
		"(*sync.RWMutex).RLock": "(*sync.RWMutex).RUnlock",
	}
}

// syncMethod names a statically resolved method of the sync package, empty for
// any other call.
func syncMethod(common *ssa.CallCommon) string {
	callee := common.StaticCallee()
	if callee == nil || callee.Pkg == nil || callee.Pkg.Pkg.Path() != "sync" || len(common.Args) == 0 {
		return ""
	}
	return callee.String()
}

// deferredUnlock recognises `defer func() { mu.Unlock() }()`: a deferred
// function literal that unlocks a lock it captured.
func deferredUnlock(instr ssa.Instruction, unlock, key string) bool {
	d, ok := instr.(*ssa.Defer)
	if !ok {
		return false
	}
	closure, ok := d.Common().Value.(*ssa.MakeClosure)
	if !ok {
		return false
	}
	fn, ok := closure.Fn.(*ssa.Function)
	if !ok {
		return false
	}
	captured := map[*ssa.FreeVar]string{}
	for i, binding := range closure.Bindings {
		if i < len(fn.FreeVars) {
			captured[fn.FreeVars[i]] = keyOf(binding)
		}
	}
	for _, block := range fn.Blocks {
		for _, inner := range block.Instrs {
			call, isCall := inner.(ssa.CallInstruction)
			if !isCall || syncMethod(call.Common()) != unlock {
				continue
			}
			if keyThrough(call.Common().Args[0], captured) == key {
				return true
			}
		}
	}
	return false
}

// keyOf names the lock an expression denotes, so that two expressions for the
// same lock compare equal: a parameter, a global, a local, and a field of any
// of those. It returns the empty string for anything it cannot name, such as an
// element of a slice or a pointer that two branches set differently.
func keyOf(v ssa.Value) string {
	return keyThrough(v, nil)
}

// keyThrough is keyOf inside a function literal, where a captured variable
// stands for the outer expression it was bound to.
func keyThrough(v ssa.Value, captured map[*ssa.FreeVar]string) string {
	switch x := v.(type) {
	case *ssa.Parameter:
		return "param:" + x.Name()
	case *ssa.Global:
		return "global:" + x.String()
	case *ssa.Alloc:
		return "local:" + strconv.Itoa(int(x.Pos()))
	case *ssa.FreeVar:
		if outer, ok := captured[x]; ok {
			return outer
		}
		return "free:" + x.Name()
	case *ssa.FieldAddr:
		base := keyThrough(x.X, captured)
		if base == "" {
			return ""
		}
		return base + "." + strconv.Itoa(x.Field)
	case *ssa.UnOp:
		base := keyThrough(x.X, captured)
		if base == "" {
			return ""
		}
		return "*" + base
	default:
		return ""
	}
}

// lockObject is the declared thing a lock expression denotes when that thing
// is visible to more than one function: a struct field or a package variable.
// A lock that is a local or a parameter has none.
func lockObject(v ssa.Value) types.Object {
	switch x := v.(type) {
	case *ssa.Global:
		return x.Object()
	case *ssa.FieldAddr:
		pointer, ok := x.X.Type().Underlying().(*types.Pointer)
		if !ok {
			return nil
		}
		fields, ok := pointer.Elem().Underlying().(*types.Struct)
		if !ok || x.Field >= fields.NumFields() {
			return nil
		}
		return fields.Field(x.Field)
	default:
		return nil
	}
}
