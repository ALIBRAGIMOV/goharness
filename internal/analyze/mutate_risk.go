package analyze

import (
	"go/ast"
	"go/token"
	"slices"
	"strconv"
	"strings"
)

// The operators in this file aim at the two things a change most often gets
// wrong without a test noticing: what happens when something fails, and what
// happens when the work is cancelled. The first group disables a guard the
// code already has. The second, enabled only on request, leaves the code alone
// and makes what it calls misbehave.

// text is the source of one node.
func (c collector) text(n ast.Node) string {
	return string(c.src[c.fset.Position(n.Pos()).Offset:c.fset.Position(n.End()).Offset])
}

// replace builds the edit that substitutes one node's source.
func (c collector) replace(n ast.Node, replacement, operator, description string) edit {
	start := c.fset.Position(n.Pos())
	return edit{
		offset: start.Offset, length: c.fset.Position(n.End()).Offset - start.Offset,
		replacement: replacement, operator: operator, description: description, line: start.Line,
	}
}

// insertAfter builds the edit that adds source after one node.
func (c collector) insertAfter(n ast.Node, addition, operator, description string) edit {
	end := c.fset.Position(n.End())
	return edit{
		offset: end.Offset, replacement: addition, operator: operator, description: description,
		line: c.fset.Position(n.Pos()).Line,
	}
}

// guardEdits disables a branch that exists to handle an error or a
// cancellation, by making its condition false while still evaluating it.
//
// The condition is kept and conjoined with false rather than replaced, so a
// variable it declares stays used and the mutant compiles. A test suite that
// passes with the branch gone never takes it, which is the precise sense in
// which an error path is untested.
func (c collector) guardEdits(stmt *ast.IfStmt) []edit {
	operator, what := guardKind(stmt)
	if operator == "" {
		return nil
	}
	return []edit{c.replace(stmt.Cond, "("+c.text(stmt.Cond)+") && false", operator, what+" disabled")}
}

// negationEdits negates the condition of an if statement that no other
// operator changes: one with no comparison to flip and nothing to disable. The
// comma-ok test and the boolean flag are the commonest decisions in Go, and
// without this a function made of them offered no mutant, so a change of such
// functions met the mutation obligation with no test having been asked
// anything. A negated ! is removed rather than doubled, which is the mutant a
// reader would write.
func (c collector) negationEdits(stmt *ast.IfStmt) []edit {
	compares := false
	ast.Inspect(stmt.Cond, func(n ast.Node) bool {
		if b, ok := n.(*ast.BinaryExpr); ok {
			if _, flips := flipRelational(b.Op); flips {
				compares = true
			}
		}
		return !compares
	})
	if compares {
		return nil
	}
	cond := c.text(stmt.Cond)
	what := "condition " + cond + " negated"
	if len(cond) > maxNegatedCondition {
		what = "condition of an if statement negated"
	}
	if not, ok := ast.Unparen(stmt.Cond).(*ast.UnaryExpr); ok && not.Op == token.NOT {
		return []edit{c.replace(stmt.Cond, c.text(not.X), "negation", what)}
	}
	return []edit{c.replace(stmt.Cond, "!("+cond+")", "negation", what)}
}

// maxNegatedCondition is how much of a condition a mutant's description
// quotes; past it the description names the statement instead.
const maxNegatedCondition = 40

// guardKind recognises an if statement that tests for cancellation or for an
// error, reading the initialiser as well as the condition because the common
// form computes the value in one and compares it in the other. Cancellation is
// looked for first: a check of ctx.Err is both, and the more specific name is
// the one a reader needs.
func guardKind(stmt *ast.IfStmt) (operator, what string) {
	cancellation, failure := false, false
	inspect := func(n ast.Node) bool {
		switch node := n.(type) {
		case *ast.CallExpr:
			switch qualifiedCallee(node) {
			case "context.Cause", "ctx.Err":
				cancellation = true
			case "errors.Is", "errors.As":
				failure = true
			}
		case *ast.BinaryExpr:
			if node.Op == token.NEQ && isNil(node.Y) && isErrorName(node.X) {
				failure = true
			}
		}
		return true
	}
	if stmt.Init != nil {
		ast.Inspect(stmt.Init, inspect)
	}
	ast.Inspect(stmt.Cond, inspect)
	switch {
	case cancellation:
		return "cancellation-check", "cancellation check"
	case failure:
		return "error-branch", "error branch"
	default:
		return "", ""
	}
}

// cancellationCaseEdits makes the case of a select that waits for cancellation
// never ready, by receiving from a nil channel in its place.
func (c collector) cancellationCaseEdits(clause *ast.CommClause) []edit {
	var recv ast.Expr
	switch comm := clause.Comm.(type) {
	case *ast.ExprStmt:
		recv = comm.X
	case *ast.AssignStmt:
		if len(comm.Rhs) == 1 {
			recv = comm.Rhs[0]
		}
	}
	unary, ok := recv.(*ast.UnaryExpr)
	if !ok || unary.Op != token.ARROW {
		return nil
	}
	call, ok := unary.X.(*ast.CallExpr)
	if !ok || !strings.HasSuffix(qualifiedCallee(call), ".Done") {
		return nil
	}
	return []edit{c.replace(call, "(<-chan struct{})(nil)", "cancellation-case",
		"the cancellation case of a select made never ready")}
}

// faultEdits injects a failure at a boundary the function crosses.
//
// A boundary here is a call through a selector: a method or another package's
// function. That is where a real system fails, and it is recognised by shape,
// so a call that only looks like one yields a mutant that does not compile,
// which the engine counts as unsupported rather than as a result.
func (c collector) faultEdits(n ast.Node) []edit {
	switch node := n.(type) {
	case *ast.AssignStmt:
		return c.failedCallEdits(node)
	case *ast.CallExpr:
		return c.cancelledCallEdits(node)
	case *ast.BlockStmt:
		var edits []edit
		for _, stmt := range node.List {
			edits = append(edits, c.statementFaults(stmt)...)
		}
		return edits
	default:
		return nil
	}
}

// failedCallEdits makes a call that reported success report an injected error
// instead, whenever its last result lands in a variable named for an error.
func (c collector) failedCallEdits(assign *ast.AssignStmt) []edit {
	if len(assign.Rhs) != 1 || len(assign.Lhs) == 0 || len(assign.Lhs) > 3 {
		return nil
	}
	call, ok := assign.Rhs[0].(*ast.CallExpr)
	if !ok || !crossesBoundary(call) || !isErrorName(assign.Lhs[len(assign.Lhs)-1]) {
		return nil
	}
	e := c.replace(call, "goharnessFault"+strconv.Itoa(len(assign.Lhs))+"("+c.text(call)+")",
		"fault-error", "an injected failure of "+qualifiedCallee(call))
	e.fault, e.support = true, true
	return []edit{e}
}

// cancelledCallEdits hands a boundary call a context that is already
// cancelled.
func (c collector) cancelledCallEdits(call *ast.CallExpr) []edit {
	if len(call.Args) == 0 || !crossesBoundary(call) || strings.HasPrefix(qualifiedCallee(call), "context.") {
		return nil
	}
	ctx, ok := call.Args[0].(*ast.Ident)
	if !ok || ctx.Name != "ctx" {
		return nil
	}
	e := c.replace(ctx, "goharnessCancelled(ctx)", "fault-cancel",
		"an already cancelled context passed to "+qualifiedCallee(call))
	e.fault, e.support = true, true
	return []edit{e}
}

// statementFaults are the faults that need a whole statement of a block: a
// response turned into a server error, and a delivery performed twice.
func (c collector) statementFaults(stmt ast.Stmt) []edit {
	switch node := stmt.(type) {
	case *ast.AssignStmt:
		if len(node.Lhs) != 2 || len(node.Rhs) != 1 {
			return nil
		}
		call, ok := node.Rhs[0].(*ast.CallExpr)
		resp, named := node.Lhs[0].(*ast.Ident)
		if !ok || !named || resp.Name == "_" || !slices.Contains(httpCalls(), selectorName(call)) {
			return nil
		}
		e := c.insertAfter(node, "; if "+resp.Name+" != nil { "+resp.Name+".StatusCode = 503 }",
			"fault-status", "the response of "+qualifiedCallee(call)+" turned into a 503")
		e.fault = true
		return []edit{e}
	case *ast.ExprStmt:
		call, ok := node.X.(*ast.CallExpr)
		if !ok || !slices.Contains(deliveryCalls(), selectorName(call)) {
			return nil
		}
		e := c.insertAfter(node, "; "+c.text(call), "fault-duplicate", qualifiedCallee(call)+" performed twice")
		e.fault = true
		return []edit{e}
	default:
		return nil
	}
}

// httpCalls are the method names that return an HTTP response beside an error.
func httpCalls() []string {
	return []string{"Do", "Get", "Head", "Post", "PostForm", "RoundTrip"}
}

// deliveryCalls are the method names that hand something on once: a message, a
// write, an effect. Performing one twice is what an at-least-once transport
// does to its consumers.
func deliveryCalls() []string {
	return []string{
		"Apply", "Deliver", "Dispatch", "Emit", "Enqueue", "Handle", "Insert",
		"Process", "Publish", "Record", "Save", "Send", "Store", "Write",
	}
}

func crossesBoundary(call *ast.CallExpr) bool {
	_, ok := call.Fun.(*ast.SelectorExpr)
	return ok
}

// selectorName is the method or function name of a call through a selector,
// empty for any other call.
func selectorName(call *ast.CallExpr) string {
	if sel, ok := call.Fun.(*ast.SelectorExpr); ok {
		return sel.Sel.Name
	}
	return ""
}

// qualifiedCallee renders a call's function the way it is written, for the
// simple shapes: f, x.f, x.y.f. Anything else is named by its last selector.
func qualifiedCallee(call *ast.CallExpr) string {
	switch fun := call.Fun.(type) {
	case *ast.Ident:
		return fun.Name
	case *ast.SelectorExpr:
		if x, ok := fun.X.(*ast.Ident); ok {
			return x.Name + "." + fun.Sel.Name
		}
		if inner, ok := fun.X.(*ast.SelectorExpr); ok {
			return inner.Sel.Name + "." + fun.Sel.Name
		}
		return fun.Sel.Name
	default:
		return "a call"
	}
}

func isNil(e ast.Expr) bool {
	ident, ok := e.(*ast.Ident)
	return ok && ident.Name == "nil"
}

// isErrorName reports an identifier named the way Go code names an error.
func isErrorName(e ast.Expr) bool {
	ident, ok := e.(*ast.Ident)
	if !ok {
		return false
	}
	return ident.Name == "err" || strings.HasSuffix(ident.Name, "Err") || strings.HasSuffix(ident.Name, "err")
}

// faultSupport is the file a fault mutant adds to its package. It uses only the
// standard library, so it compiles inside any module, and every name in it
// carries a prefix no hand-written code would choose.
func faultSupport(pkgName string) []byte {
	return []byte(`package ` + pkgName + `

import (
	"context"
	"errors"
)

var errGoharnessInjected = errors.New("goharness: injected fault")

func goharnessFault1(err error) error {
	if err == nil {
		return errGoharnessInjected
	}
	return err
}

func goharnessFault2[A any](a A, err error) (A, error) {
	return a, goharnessFault1(err)
}

func goharnessFault3[A, B any](a A, b B, err error) (A, B, error) {
	return a, b, goharnessFault1(err)
}

func goharnessCancelled(ctx context.Context) context.Context {
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	return cancelled
}

var (
	_ = goharnessFault1
	_ = goharnessFault2[int]
	_ = goharnessFault3[int, int]
	_ = goharnessCancelled
)
`)
}
