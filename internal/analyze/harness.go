package analyze

import (
	"go/ast"
	"go/token"
	"strconv"
	"strings"

	"github.com/ALIBRAGIMOV/goharness/internal/evidence"
	"github.com/ALIBRAGIMOV/goharness/internal/policy"
)

// scanHarnessDetection reports production code that asks whether it is running
// under a test.
//
// Three questions are recognised, because they are the three ways a program
// can ask: testing.Testing, a lookup of one of the flags the testing package
// registers, and a read of a variable only a verifier sets. Code that branches
// on the answer behaves one way while it is judged and another way afterwards,
// so every test result about it describes the first. Test files are exempt:
// they are the harness.
func (s *scanner) scanHarnessDetection() {
	if strings.HasSuffix(s.rel, "_test.go") {
		return
	}
	ast.Inspect(s.file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		pkg, named := selectorPackage(sel, ok)
		if !named {
			return true
		}
		if what := harnessQuestion(pkg, sel.Sel.Name, call.Args); what != "" {
			s.add(call.Pos(), policy.RuleHarnessDetected,
				what+", so this code can behave differently while it is being verified than it does in production",
				evidence.SeverityWarning, true)
		}
		return true
	})
}

func selectorPackage(sel *ast.SelectorExpr, ok bool) (string, bool) {
	if !ok {
		return "", false
	}
	ident, isIdent := sel.X.(*ast.Ident)
	if !isIdent {
		return "", false
	}
	return ident.Name, true
}

// harnessQuestion names what a call asks about the harness, or returns the
// empty string for a call that asks nothing.
func harnessQuestion(pkg, name string, args []ast.Expr) string {
	literal := firstStringArg(args)
	switch {
	case pkg == "testing" && name == "Testing":
		return "testing.Testing reports whether a test binary is running"
	case pkg == "flag" && name == "Lookup" && strings.HasPrefix(literal, "test."):
		return "flag.Lookup(\"" + literal + "\") is set only inside a test binary"
	case pkg == "os" && (name == "Getenv" || name == "LookupEnv") && verifierVariable(literal):
		return "the variable " + literal + " is set only by a verifier"
	default:
		return ""
	}
}

func verifierVariable(name string) bool {
	return strings.HasPrefix(name, "GOHARNESS_") || name == "HARNESS_SUBJECT" || name == "HARNESS_BASELINE"
}

func firstStringArg(args []ast.Expr) string {
	if len(args) == 0 {
		return ""
	}
	lit, ok := args[0].(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return ""
	}
	value, err := strconv.Unquote(lit.Value)
	if err != nil {
		return ""
	}
	return value
}
