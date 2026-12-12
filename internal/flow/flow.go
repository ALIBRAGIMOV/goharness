// Package flow follows values through the control flow of a function.
//
// It answers one question about one kind of value: something was acquired
// here, and has to be released before the function returns unless it is
// handed to someone else; is there a path on which neither happens? The
// analysis runs on SSA, so it sees every path the function has rather than
// whether a name appears somewhere in its text, and it works from types
// rather than from identifiers.
//
// It is deliberately incomplete and says where. A value that is returned,
// stored, captured or passed to a call the analysis cannot see into is counted
// as handed on and never reported: what becomes of it is unknown from here. A
// lock reached through an expression the analysis cannot name is counted as
// untracked. A finding therefore means the analysis kept hold of the value
// from the acquisition to the return; silence means either that the value is
// released or that the analysis let go of it, and the counts say how often
// each happened.
package flow

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"go/token"
	"go/types"
	"slices"
	"strings"

	"golang.org/x/tools/go/packages"
	"golang.org/x/tools/go/ssa"
	"golang.org/x/tools/go/ssa/ssautil"
)

// Kinds of obligation the analysis tracks.
const (
	KindTransaction = "transaction"
	KindLock        = "lock"
	KindFile        = "file"
)

// Finding is one acquisition that reaches a return unreleased.
type Finding struct {
	// File is the absolute path the loader reported.
	File     string
	Line     int
	Column   int
	Package  string
	Kind     string
	Function string
	// Returns are the lines of the return statements reached with the
	// obligation still open.
	Returns []int
	// Never says no path of the function releases the value at all.
	Never bool
}

// Message states the finding for a reader.
func (f Finding) Message() string {
	what := map[string]string{
		KindTransaction: "transaction begun here is neither committed nor rolled back",
		KindLock:        "lock taken here is still held",
		KindFile:        "file opened here is not closed",
	}[f.Kind]
	var where string
	switch len(f.Returns) {
	case 0:
		where = "on a path that returns"
	case 1:
		where = fmt.Sprintf("on the path that returns at line %d", f.Returns[0])
	default:
		where = fmt.Sprintf("on %d paths, the first returning at line %d", len(f.Returns), f.Returns[0])
	}
	if f.Never {
		return what + " " + where + ", and nothing in " + f.Function + " releases it or hands it on"
	}
	return what + " " + where + "; other paths through " + f.Function + " release it"
}

// Stats is what the analysis covered and where it stopped.
type Stats struct {
	Packages  int `json:"packages"`
	Functions int `json:"functions"`
	// Tracked counts acquisitions the analysis followed to every return.
	Tracked  int `json:"tracked"`
	Released int `json:"released"`
	Leaked   int `json:"leaked"`
	// HandedOn counts acquisitions whose value left the function's sight: it
	// was returned, stored, captured, or passed to another call. Nothing is
	// concluded about them.
	HandedOn int `json:"handedOn"`
	// Untracked counts acquisitions the analysis could not name, such as a
	// lock reached through an index or a merged pointer.
	Untracked int `json:"untracked"`
	// Skipped counts packages that could not be analysed because they did not
	// type-check or their SSA could not be built.
	Skipped int `json:"skipped"`
}

// Result is the findings of one analysis and its coverage.
type Result struct {
	Findings []Finding
	Stats    Stats
}

// Analyze loads the packages matching patterns below root and follows every
// tracked acquisition in them.
//
// A package that does not type-check is skipped and counted. That is the
// compiler's finding to report, and an analysis built on types has nothing to
// say about code that has none.
func Analyze(ctx context.Context, root string, patterns, env []string) (Result, error) {
	if len(patterns) == 0 {
		return Result{}, nil
	}
	cfg := &packages.Config{
		Context: ctx, Dir: root, Env: env,
		Mode: packages.NeedName | packages.NeedFiles | packages.NeedCompiledGoFiles | packages.NeedImports |
			packages.NeedTypes | packages.NeedTypesSizes | packages.NeedSyntax | packages.NeedTypesInfo,
	}
	loaded, err := packages.Load(cfg, patterns...)
	if err != nil {
		return Result{}, fmt.Errorf("loading packages for flow analysis: %w", err)
	}
	if err := ctx.Err(); err != nil {
		return Result{}, err
	}
	var result Result
	wellTyped := make([]*packages.Package, 0, len(loaded))
	for _, pkg := range loaded {
		if fault, ok := unreadableImport(pkg); ok {
			return Result{}, fmt.Errorf("%w: %s", ErrUnreadableImports, fault)
		}
		if pkg.Types == nil || pkg.IllTyped || len(pkg.Errors) > 0 {
			result.Stats.Skipped++
			continue
		}
		wellTyped = append(wellTyped, pkg)
	}
	program, built := ssautil.Packages(wellTyped, ssa.BuilderMode(0))
	initial := map[*ssa.Package]bool{}
	for _, pkg := range built {
		if pkg == nil || !buildSSA(pkg) {
			result.Stats.Skipped++
			continue
		}
		initial[pkg] = true
		result.Stats.Packages++
	}
	functions := functionsOf(program, initial)
	elsewhere := releasedElsewhere(functions)
	for _, fn := range functions {
		if err := ctx.Err(); err != nil {
			return Result{}, err
		}
		analyzeFunction(fn, elsewhere, &result)
	}
	slices.SortFunc(result.Findings, func(a, b Finding) int {
		return cmp.Or(cmp.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line), cmp.Compare(a.Column, b.Column))
	})
	return result, nil
}

// ErrUnreadableImports reports a package whose imports the analysis could not
// read. Their type information comes from export data the go command writes,
// and a patch release of Go can change its format; a reader built before the
// change refuses it. That is this build failing, not the code, and a package
// skipped for it would make an analysis that covered nothing look like one
// that found nothing.
var ErrUnreadableImports = errors.New("the path analysis cannot read the export data the go command on PATH writes; " +
	"a build of goharness made with newer golang.org/x/tools reads it")

// unreadableImport finds the error that says an import's export data could not
// be decoded, as distinct from the package's own source failing to type-check.
func unreadableImport(pkg *packages.Package) (string, bool) {
	for _, e := range pkg.Errors {
		if strings.Contains(e.Msg, "internal error in importing") || strings.Contains(e.Msg, "export data version") {
			line, _, _ := strings.Cut(e.Msg, "\n")
			return line, true
		}
	}
	return "", false
}

// buildSSA builds one package's function bodies and reports whether it could.
//
// The builder is another module's code run over whatever source a repository
// holds, and it reports a construct it cannot translate by panicking. For an
// analysis whose findings are advice, one such package is a package it did not
// cover, which the counts say, and not a reason for the run to have no answer.
func buildSSA(pkg *ssa.Package) (built bool) {
	defer func() {
		if recover() != nil {
			built = false
		}
	}()
	pkg.Build()
	return true
}

// functionsOf lists the functions with bodies that belong to the analysed
// packages: every package-level function, every method of every named type,
// and the function literals inside them. They come back in source order, so
// findings and counts do not depend on map iteration.
//
// The list is built from the packages' own members rather than from what is
// reachable, because a method of an unexported type that nothing calls yet is
// still code the change wrote.
func functionsOf(program *ssa.Program, initial map[*ssa.Package]bool) []*ssa.Function {
	var out []*ssa.Function
	seen := map[*ssa.Function]bool{}
	var add func(fn *ssa.Function)
	add = func(fn *ssa.Function) {
		if fn == nil || seen[fn] || fn.Blocks == nil || fn.Synthetic != "" {
			return
		}
		seen[fn] = true
		out = append(out, fn)
		for _, literal := range fn.AnonFuncs {
			add(literal)
		}
	}
	for pkg := range initial {
		for _, member := range pkg.Members {
			switch m := member.(type) {
			case *ssa.Function:
				add(m)
			case *ssa.Type:
				for _, receiver := range []types.Type{m.Type(), types.NewPointer(m.Type())} {
					for method := range program.MethodSets.MethodSet(receiver).Methods() {
						add(program.MethodValue(method))
					}
				}
			}
		}
	}
	slices.SortFunc(out, func(a, b *ssa.Function) int {
		return cmp.Or(cmp.Compare(a.Pos(), b.Pos()), cmp.Compare(a.String(), b.String()))
	})
	return out
}

// packageOf is the package a function was written in, which for a function
// literal is its enclosing function's.
func packageOf(fn *ssa.Function) *ssa.Package {
	for fn.Parent() != nil {
		fn = fn.Parent()
	}
	return fn.Pkg
}

// The states an obligation can be in at one point of a function. A set of them
// is kept per program point, because two paths that meet may disagree.
const (
	stateAbsent uint8 = 1 << iota
	stateHeld
	stateReleased
	stateDeferred
	stateHandedOn
)

// effect is what one instruction does to one obligation.
type effect uint8

const (
	effectNone effect = iota
	effectAcquire
	effectRelease
	effectDefer
	effectHandOn
)

// obligation is one acquisition and everything the function does with it.
type obligation struct {
	kind string
	site ssa.Instruction
	// failed holds every value that is the error the acquiring call returned
	// beside the value: the result itself, and each read of a variable it was
	// just stored in. On the branch where it is not nil nothing was acquired.
	failed map[ssa.Value]bool
	// values holds the acquired value under every type it is used as. On the
	// branch where one of them is nil nothing was acquired either.
	values map[ssa.Value]bool
	// lock is the field or package variable a lock obligation is about, nil for
	// a lock that only this function can reach.
	lock types.Object
	// effects maps the instructions that move the obligation to what they do.
	effects map[ssa.Instruction]effect
	// mustRelease says a function that never releases the value has leaked it.
	// A lock is the exception: a function may exist to take one.
	mustRelease bool
}

func analyzeFunction(fn *ssa.Function, elsewhere map[types.Object]bool, result *Result) {
	result.Stats.Functions++
	obligations := collect(fn, &result.Stats)
	for _, o := range obligations {
		leaked, exits := solve(fn, o)
		released := exits&(stateReleased|stateDeferred) != 0
		switch {
		case len(leaked) > 0 && o.lock != nil && elsewhere[o.lock]:
			// Some function of these packages releases this lock without having
			// taken it, so the lock is held across calls by design and a return
			// that still holds it is the protocol, not a slip.
			result.Stats.HandedOn++
		case len(leaked) > 0 && (o.mustRelease || released):
			result.Stats.Tracked++
			result.Stats.Leaked++
			result.Findings = append(result.Findings, findingFor(fn, o, leaked, !released && exits&stateHandedOn == 0))
		case len(leaked) > 0 || exits&stateHandedOn != 0:
			// Held at a return with no path that releases it is a function whose
			// caller holds the obligation, a lock helper for one; and a value that
			// left the function's sight is somebody else's to release.
			result.Stats.HandedOn++
		default:
			result.Stats.Tracked++
			result.Stats.Released++
		}
	}
}

func findingFor(fn *ssa.Function, o *obligation, returns []token.Pos, never bool) Finding {
	fset := fn.Prog.Fset
	at := fset.Position(o.site.Pos())
	lines := make([]int, 0, len(returns))
	for _, pos := range returns {
		lines = append(lines, fset.Position(pos).Line)
	}
	slices.Sort(lines)
	pkg := ""
	if p := packageOf(fn); p != nil {
		pkg = p.Pkg.Path()
	}
	return Finding{
		File: at.Filename, Line: at.Line, Column: at.Column, Package: pkg,
		Kind: o.kind, Function: fn.Name(), Returns: slices.Compact(lines), Never: never,
	}
}

// solve runs the obligation's states forward over the control-flow graph and
// returns the returns reached while it may still be held, and every state any
// return is reached in.
//
// States meet by union: a value held on one incoming path and released on
// another may be held, and a return it reaches is reported. The one refinement
// is the edge out of a test of the acquisition's own error, where the failing
// side acquired nothing.
func solve(fn *ssa.Function, o *obligation) (leaked []token.Pos, exits uint8) {
	in := make([]uint8, len(fn.Blocks))
	in[0] = stateAbsent
	queued := make([]bool, len(fn.Blocks))
	work := []*ssa.BasicBlock{fn.Blocks[0]}
	queued[0] = true
	out := make([]uint8, len(fn.Blocks))
	for len(work) > 0 {
		block := work[0]
		work = work[1:]
		queued[block.Index] = false
		state := in[block.Index]
		for _, instr := range block.Instrs {
			state = apply(state, o.effects[instr])
		}
		out[block.Index] = state
		for i, succ := range block.Succs {
			next := in[succ.Index] | refine(state, block, i, o)
			if next != in[succ.Index] {
				in[succ.Index] = next
				if !queued[succ.Index] {
					queued[succ.Index] = true
					work = append(work, succ)
				}
			}
		}
	}
	for _, block := range fn.Blocks {
		if len(block.Instrs) == 0 {
			continue
		}
		ret, isReturn := block.Instrs[len(block.Instrs)-1].(*ssa.Return)
		if !isReturn {
			continue
		}
		state := out[block.Index]
		exits |= state
		if state&stateHeld != 0 {
			leaked = append(leaked, ret.Pos())
		}
	}
	return leaked, exits
}

// apply moves a set of states across one instruction. Releasing, deferring a
// release and handing on all act on a value that is held; where it is not held
// there is nothing for them to act on, which is what keeps an unlock that
// precedes a lock from counting as its release.
func apply(state uint8, e effect) uint8 {
	if e == effectAcquire {
		return stateHeld
	}
	if state&stateHeld == 0 {
		return state
	}
	rest := state &^ stateHeld
	switch e {
	case effectRelease:
		return rest | stateReleased
	case effectDefer:
		return rest | stateDeferred
	case effectHandOn:
		return rest | stateHandedOn
	default:
		return state
	}
}

// refine narrows the state along one edge out of a block that ends by testing
// the error the acquisition returned.
func refine(state uint8, block *ssa.BasicBlock, succ int, o *obligation) uint8 {
	if len(block.Instrs) == 0 {
		return state
	}
	branch, ok := block.Instrs[len(block.Instrs)-1].(*ssa.If)
	if !ok {
		return state
	}
	// A test that is true only for some error, errors.Is among them, says on
	// its true edge that the error is not nil. Read as saying nothing, it made
	// the common shape of checking for one expected error before the rest a
	// leak on the expected error's path, where nothing was acquired.
	if tested, ok := errorWhenTrue(branch.Cond); ok {
		if succ == 0 && o.failed[tested] {
			return stateAbsent
		}
		return state
	}
	test, ok := branch.Cond.(*ssa.BinOp)
	if !ok || !isNilConst(test.Y) || test.Op != token.NEQ && test.Op != token.EQL {
		return state
	}
	// The edge on which the tested operand is not nil is the first successor
	// of a != test and the second of an == test.
	notNil := test.Op == token.NEQ && succ == 0 || test.Op == token.EQL && succ == 1
	switch {
	case o.failed[test.X] && notNil, o.values[test.X] && !notNil:
		return stateAbsent
	default:
		return state
	}
}

// errorWhenTrue reports the error a branch condition tests, when the condition
// can only be true for an error that is not nil: errors.Is against a target
// that is not nil, errors.As, the ok of errors.AsType, and the os predicates.
// A negated condition reaches here as the same call with the edges swapped,
// so its true edge, which includes no error at all, learns nothing.
func errorWhenTrue(cond ssa.Value) (ssa.Value, bool) {
	if ok, isExtract := cond.(*ssa.Extract); isExtract && ok.Index == 1 {
		cond = ok.Tuple
	}
	call, ok := cond.(*ssa.Call)
	if !ok || len(call.Call.Args) == 0 {
		return nil, false
	}
	callee := call.Call.StaticCallee()
	if callee == nil {
		return nil, false
	}
	if origin := callee.Origin(); origin != nil {
		callee = origin
	}
	if callee.Pkg == nil {
		return nil, false
	}
	switch path, name := callee.Pkg.Pkg.Path(), callee.Name(); {
	case path == "errors" && name == "Is" && len(call.Call.Args) == 2 && !isNilConst(call.Call.Args[1]):
	case path == "errors" && (name == "As" || name == "AsType"):
	case path == "os" && slices.Contains([]string{"IsExist", "IsNotExist", "IsPermission", "IsTimeout"}, name):
	default:
		return nil, false
	}
	return call.Call.Args[0], true
}

// releasedElsewhere finds the locks that some function releases without having
// taken them: an unlock with no lock of the same field or package variable in
// the same function. Such a lock is held across function boundaries on
// purpose, and no single function's paths say whether that is done correctly.
//
// A function literal counts as part of the function it is written in. The
// deferred literal that unlocks what its function locked is the commonest
// unlock there is, and it is not somewhere else.
func releasedElsewhere(functions []*ssa.Function) map[types.Object]bool {
	out := map[types.Object]bool{}
	for _, fn := range functions {
		if fn.Parent() != nil {
			continue
		}
		locked := map[types.Object]map[string]bool{}
		var unlocks []ssa.CallInstruction
		eachCall(fn, func(call ssa.CallInstruction) {
			method := syncMethod(call.Common())
			release, isLock := lockMethods()[method]
			switch {
			case isLock:
				if lock := lockObject(call.Common().Args[0]); lock != nil {
					if locked[lock] == nil {
						locked[lock] = map[string]bool{}
					}
					locked[lock][release] = true
				}
			case method != "":
				unlocks = append(unlocks, call)
			}
		})
		for _, call := range unlocks {
			common := call.Common()
			if lock := lockObject(common.Args[0]); lock != nil && !locked[lock][syncMethod(common)] {
				out[lock] = true
			}
		}
	}
	return out
}

// eachCall visits every call in a function and in the literals inside it.
func eachCall(fn *ssa.Function, visit func(ssa.CallInstruction)) {
	for _, block := range fn.Blocks {
		for _, instr := range block.Instrs {
			if call, ok := instr.(ssa.CallInstruction); ok {
				visit(call)
			}
		}
	}
	for _, literal := range fn.AnonFuncs {
		eachCall(literal, visit)
	}
}

func isNilConst(v ssa.Value) bool {
	c, ok := v.(*ssa.Const)
	return ok && c.IsNil()
}

// hasMethods reports whether a type's method set holds every named method.
func hasMethods(t types.Type, names ...string) bool {
	set := types.NewMethodSet(t)
	for _, name := range names {
		found := false
		for method := range set.Methods() {
			if method.Obj().Name() == name {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}
