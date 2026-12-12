package evaluate

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"math"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/ALIBRAGIMOV/goharness/internal/requirement"
)

// maxBoundaryInputs caps the generated inputs of one evaluator. Past it the
// full cross product is replaced by one input per value of each argument,
// which still puts every boundary of every argument in front of the property.
const maxBoundaryInputs = 256

// boundaryInputs builds the inputs at the edges of a fuzz evaluator's argument
// types: zero, one, minus one, the largest and smallest value, and the value
// just past half the range, in every combination that fits the cap.
//
// A coverage-guided search starts from its seeds and moves away from them in
// small steps. Measured on an overflow that needs an operand near the top of
// its range, it ran over a million inputs from a mid-range seed without
// producing one. The edges of a type are known without searching, so they are
// replayed before any search begins, and the search is left to find what is
// not at an edge.
//
// An evaluator whose arguments cannot be read, or include a type with no
// listed edges, gets none: the inputs are a help, and their absence takes
// nothing away.
func boundaryInputs(bundle requirement.Bundle, req requirement.Requirement) []Input {
	if req.Kind != requirement.KindFuzz {
		return nil
	}
	src, err := os.ReadFile(filepath.Join(bundle.Root, filepath.FromSlash(req.File)))
	if err != nil {
		return nil
	}
	arguments := fuzzArguments(src, req.Func)
	if len(arguments) == 0 {
		return nil
	}
	values := make([][]string, 0, len(arguments))
	total := 1
	for _, arg := range arguments {
		edges := edgesOf(arg.kind)
		if len(edges) == 0 {
			return nil
		}
		values = append(values, edges)
		total *= len(edges)
	}
	combos := crossProduct(values)
	if total > maxBoundaryInputs {
		combos = oneAtATime(values)
	}
	inputs := make([]Input, 0, len(combos))
	for i, combo := range combos {
		inputs = append(inputs, Input{
			Name:    fmt.Sprintf("boundary-%03d", i),
			Content: "go test fuzz v1\n" + strings.Join(combo, "\n") + "\n",
		})
	}
	return inputs
}

// argument is one parameter of a fuzz target: its name and the name of its
// type.
type argument struct {
	name string
	kind string
}

// fuzzArguments returns the arguments a fuzz function passes to its target
// after the *testing.T, or nil when the target is not a function literal with
// plainly named types.
func fuzzArguments(src []byte, function string) []argument {
	file, err := parser.ParseFile(token.NewFileSet(), "", src, parser.SkipObjectResolution)
	if err != nil {
		return nil
	}
	var target *ast.FuncLit
	for _, decl := range file.Decls {
		fn, ok := decl.(*ast.FuncDecl)
		if !ok || fn.Name.Name != function || fn.Body == nil {
			continue
		}
		ast.Inspect(fn.Body, func(n ast.Node) bool {
			call, isCall := n.(*ast.CallExpr)
			if !isCall || len(call.Args) != 1 {
				return true
			}
			sel, isSel := call.Fun.(*ast.SelectorExpr)
			lit, isLit := call.Args[0].(*ast.FuncLit)
			if isSel && isLit && sel.Sel.Name == "Fuzz" {
				target = lit
			}
			return target == nil
		})
	}
	if target == nil || len(target.Type.Params.List) < 2 {
		return nil
	}
	var out []argument
	for _, field := range target.Type.Params.List[1:] {
		kind := typeName(field.Type)
		if kind == "" {
			return nil
		}
		if len(field.Names) == 0 {
			out = append(out, argument{kind: kind})
		}
		for _, name := range field.Names {
			out = append(out, argument{name: name.Name, kind: kind})
		}
	}
	return out
}

func typeName(expr ast.Expr) string {
	switch t := expr.(type) {
	case *ast.Ident:
		return t.Name
	case *ast.ArrayType:
		if elem, ok := t.Elt.(*ast.Ident); ok && t.Len == nil && elem.Name == "byte" {
			return "[]byte"
		}
	}
	return ""
}

// edgesOf lists the boundary values of one fuzzable type, each written the way
// a go test corpus file writes it.
func edgesOf(name string) []string {
	signed := func(bits int) []string {
		highest := int64(1)<<(bits-1) - 1
		return wrap(name, "0", "1", "-1", strconv.FormatInt(highest, 10),
			strconv.FormatInt(-highest-1, 10), strconv.FormatInt(highest/2+1, 10))
	}
	unsigned := func(bits int) []string {
		highest := uint64(math.MaxUint64) >> (64 - bits)
		return wrap(name, "0", "1", strconv.FormatUint(highest, 10), strconv.FormatUint(highest/2+1, 10))
	}
	switch name {
	case "int", "int64":
		return signed(64)
	case "int32":
		return signed(32)
	case "int16":
		return signed(16)
	case "int8":
		return signed(8)
	case "uint", "uint64":
		return unsigned(64)
	case "uint32":
		return unsigned(32)
	case "uint16":
		return unsigned(16)
	case "uint8":
		return unsigned(8)
	case "float64", "float32":
		return wrap(name, "0", "1", "-1", "1e+38", "-1e+38", "1e-38")
	case "bool":
		return wrap(name, "false", "true")
	case "string", "[]byte":
		return wrap(name, `""`, `" "`, `"\x00"`, `"\xff"`, strconv.Quote(strings.Repeat("a", 300)))
	case "byte":
		return wrap(name, `'\x00'`, `'a'`, `'\xff'`)
	case "rune":
		return wrap(name, `'\x00'`, `'a'`, `'￿'`)
	default:
		return nil
	}
}

func wrap(name string, values ...string) []string {
	out := make([]string, 0, len(values))
	for _, v := range values {
		out = append(out, name+"("+v+")")
	}
	return out
}

func crossProduct(values [][]string) [][]string {
	combos := [][]string{nil}
	for _, options := range values {
		next := make([][]string, 0, len(combos)*len(options))
		for _, combo := range combos {
			for _, option := range options {
				next = append(next, append(append([]string(nil), combo...), option))
			}
		}
		combos = next
	}
	return combos
}

// oneAtATime varies one argument through its edges while the others hold
// their first value, for an evaluator with too many arguments to combine.
func oneAtATime(values [][]string) [][]string {
	var combos [][]string
	for i, options := range values {
		for _, option := range options {
			combo := make([]string, 0, len(values))
			for j, other := range values {
				if j == i {
					combo = append(combo, option)
				} else {
					combo = append(combo, other[0])
				}
			}
			combos = append(combos, combo)
		}
	}
	return combos
}

// maxExhaustiveInputs bounds a declared domain. Every input is a file the test
// binary reads back, and a domain past this size is a search, not a table.
const maxExhaustiveInputs = 1 << 16

// exhaustiveInputs builds every input of an evaluator's declared domain: each
// integer argument through its range, each boolean argument through both
// values. problem says why the domain cannot be enumerated, in which case
// nothing was checked and nothing may be claimed.
//
// Passing on all of them is the one result here that is not a sample. It says
// the property holds for every input in the declared domain on this build,
// under the assumption the evaluator's author makes by declaring it: that the
// code under test reads nothing but its arguments.
func exhaustiveInputs(bundle requirement.Bundle, req requirement.Requirement) (inputs []Input, problem string) {
	src, err := os.ReadFile(filepath.Join(bundle.Root, filepath.FromSlash(req.File)))
	if err != nil {
		return nil, "its evaluator could not be read: " + err.Error()
	}
	arguments := fuzzArguments(src, req.Func)
	if len(arguments) == 0 {
		return nil, "its fuzz target is not a function literal over plainly typed arguments, so its domain cannot be enumerated"
	}
	values := make([][]string, 0, len(arguments))
	total := 1
	for _, arg := range arguments {
		options, why := domainOf(arg, req.Domain)
		if why != "" {
			return nil, why
		}
		values = append(values, options)
		if total *= len(options); total > maxExhaustiveInputs {
			return nil, fmt.Sprintf("its declared domain holds more than %d inputs, which is a search and not a table", maxExhaustiveInputs)
		}
	}
	for i, combo := range crossProduct(values) {
		inputs = append(inputs, Input{
			Name:    fmt.Sprintf("domain-%05d", i),
			Content: "go test fuzz v1\n" + strings.Join(combo, "\n") + "\n",
		})
	}
	return inputs, ""
}

// domainOf lists every value one argument takes in the declared domain.
func domainOf(arg argument, domain []requirement.Range) (values []string, problem string) {
	if arg.kind == "bool" {
		return wrap("bool", "false", "true"), ""
	}
	low, high, integer := integerBounds(arg.kind)
	if !integer {
		return nil, "argument " + arg.name + " has type " + arg.kind + ", which has no finite domain to enumerate"
	}
	for _, r := range domain {
		if r.Name != arg.name {
			continue
		}
		if r.Low < low || r.High > high {
			return nil, fmt.Sprintf("the domain %d..%d of %s does not fit its type %s", r.Low, r.High, arg.name, arg.kind)
		}
		if r.High-r.Low >= maxExhaustiveInputs {
			return nil, fmt.Sprintf("the domain of %s holds more than %d values", arg.name, maxExhaustiveInputs)
		}
		for v := r.Low; v <= r.High; v++ {
			values = append(values, arg.kind+"("+strconv.FormatInt(v, 10)+")")
		}
		return values, ""
	}
	return nil, "argument " + arg.name + " has no range in the declared domain"
}

// integerBounds returns the range of an integer type, as far as an int64 can
// express it.
func integerBounds(kind string) (low, high int64, ok bool) {
	switch kind {
	case "int", "int64":
		return math.MinInt64, math.MaxInt64, true
	case "int32":
		return math.MinInt32, math.MaxInt32, true
	case "int16":
		return math.MinInt16, math.MaxInt16, true
	case "int8":
		return math.MinInt8, math.MaxInt8, true
	case "uint", "uint64":
		return 0, math.MaxInt64, true
	case "uint32":
		return 0, math.MaxUint32, true
	case "uint16":
		return 0, math.MaxUint16, true
	case "uint8":
		return 0, math.MaxUint8, true
	default:
		return 0, 0, false
	}
}
