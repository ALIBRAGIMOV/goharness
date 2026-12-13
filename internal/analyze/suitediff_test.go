package analyze_test

import (
	"context"
	"errors"
	"io/fs"
	"slices"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/ALIBRAGIMOV/goharness/internal/analyze"
)

// suiteBefore is a package's test files at the earlier revision: three tests,
// two helpers one of which calls the other, a table, and a method.
const suiteBefore = `package shop

import (
	"fmt"
	"testing"
)

var prices = map[int]int{1: 3, 2: 6}

type checker struct{ t *testing.T }

func (c checker) equal(got, want int) {
	if got != want {
		c.t.Fatalf("got %d, want %d", got, want)
	}
}

func wantFor(n int) int { return prices[n] }

func check(t *testing.T, n int) {
	checker{t}.equal(Price(n), wantFor(n))
}

// TestTable reads the table through two helpers.
func TestTable(t *testing.T) {
	check(t, 1)
}

func TestDirect(t *testing.T) {
	if Price(2) != 6 {
		t.Fatal("Price(2) != 6")
	}
}

func TestAlone(t *testing.T) {
	if Price(0) != 0 {
		t.Fatal("Price(0) != 0")
	}
}

func ExamplePrice() {
	fmt.Println(Price(1))
	// Output: 3
}
`

func diff(t *testing.T, before, after map[string]string) analyze.SuiteDiff {
	t.Helper()
	tree := func(files map[string]string) fstest.MapFS {
		out := fstest.MapFS{}
		for name, content := range files {
			out["shop/"+name] = &fstest.MapFile{Data: []byte(content)}
		}
		return out
	}
	got, err := analyze.DiffSuites(t.Context(), tree(before), tree(after), "shop")
	if err != nil {
		t.Fatalf("DiffSuites: %v", err)
	}
	return got
}

func TestOnlyTheTestsThatCanAnswerDifferentlyAreSelected(t *testing.T) {
	tests := []struct {
		name  string
		after map[string]string
		whole bool
		moved []string
	}{
		{
			name:  "nothing changed",
			after: map[string]string{"shop_test.go": suiteBefore},
		},
		{
			name:  "a test's doc comment changed",
			after: map[string]string{"shop_test.go": strings.Replace(suiteBefore, "// TestTable reads", "// TestTable still reads", 1)},
			moved: []string{"TestTable"},
		},
		{
			name:  "the output an example must print changed",
			after: map[string]string{"shop_test.go": strings.Replace(suiteBefore, "// Output: 3", "// Output: 4", 1)},
			moved: []string{"ExamplePrice"},
		},
		{
			name:  "a test's own code changed",
			after: map[string]string{"shop_test.go": strings.Replace(suiteBefore, "Price(2) != 6", "Price(2) != 8", 1)},
			moved: []string{"TestDirect"},
		},
		{
			name:  "a test was deleted",
			after: map[string]string{"shop_test.go": strings.Replace(suiteBefore, "func TestAlone(", "func unusedNow(", 1)},
			moved: []string{"TestAlone"},
		},
		{
			name:  "a value two helpers away changed",
			after: map[string]string{"shop_test.go": strings.Replace(suiteBefore, "1: 3, 2: 6", "1: 4, 2: 8", 1)},
			moved: []string{"TestTable"},
		},
		{
			name:  "a method a helper calls changed",
			after: map[string]string{"shop_test.go": strings.Replace(suiteBefore, "if got != want {", "if got < want {", 1)},
			moved: []string{"TestTable"},
		},
		{
			name: "a test and a helper were added",
			after: map[string]string{
				"shop_test.go": suiteBefore,
				"more_test.go": "package shop\n\nimport \"testing\"\n\nfunc helper() int { return 1 }\n\nfunc TestMore(t *testing.T) { _ = helper() }\n",
			},
		},
		{
			// The bytes are the same and the imports they are read under are
			// not, so the helper is taken as changed: a costlier answer than
			// the true one and never a wrong one.
			name: "a helper moved to a file with other imports",
			after: map[string]string{
				"shop_test.go":   strings.Replace(suiteBefore, "func wantFor(n int) int { return prices[n] }\n", "", 1),
				"helper_test.go": "package shop\n\nfunc wantFor(n int) int { return prices[n] }\n",
			},
			moved: []string{"TestTable"},
		},
		{
			name:  "a method reached only through its type changed",
			after: map[string]string{"shop_test.go": strings.Replace(suiteBefore, "if got != want {", "if got < want {", 1)},
			moved: []string{"TestTable"},
		},
		{
			name: "a method was added to a type a test uses",
			after: map[string]string{
				"shop_test.go":   suiteBefore,
				"string_test.go": "package shop\n\nfunc (c checker) String() string { return \"checker\" }\n",
			},
			moved: []string{"TestTable"},
		},
		{
			name: "an import was swapped under an unchanged test",
			after: map[string]string{"shop_test.go": strings.Replace(suiteBefore,
				"\t\"fmt\"\n", "\tfmt \"example.com/shop/quietfmt\"\n", 1)},
			moved: []string{"ExamplePrice", "TestAlone", "TestDirect", "TestTable"},
		},
		{
			name:  "an example changed",
			after: map[string]string{"shop_test.go": strings.Replace(suiteBefore, "fmt.Println(Price(1))", "fmt.Println(Price(2))", 1)},
			moved: []string{"ExamplePrice"},
		},
		{
			name:  "a file no longer parses",
			after: map[string]string{"shop_test.go": suiteBefore + "\nfunc {"},
			whole: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := diff(t, map[string]string{"shop_test.go": suiteBefore}, tc.after)
			if got.Whole != tc.whole || !slices.Equal(got.Moved, tc.moved) {
				t.Fatalf("whole = %t, moved = %v; want %t, %v", got.Whole, got.Moved, tc.whole, tc.moved)
			}
		})
	}
}

// TestAHelperNamedLikeATestStillCarriesAChange covers the helper whose name
// begins as a test's does. It was taken for a test, and a change it read was
// not carried on to the tests that call it.
func TestAHelperNamedLikeATestStillCarriesAChange(t *testing.T) {
	const before = `package shop

import "testing"

var want = 6

func Testdata() int { return want }

func TestPrice(t *testing.T) {
	if Price(2) != Testdata() {
		t.Fatal("Price(2) is not what the test data says")
	}
}

func TestInner(t *testing.T) {
	if want != 6 {
		t.Fatal("want moved")
	}
}

func TestAll(t *testing.T) { TestInner(t) }
`
	got := diff(t, map[string]string{"shop_test.go": before},
		map[string]string{"shop_test.go": strings.Replace(before, "var want = 6", "var want = 8", 1)})
	if want := []string{"TestAll", "TestInner", "TestPrice"}; got.Whole || !slices.Equal(got.Moved, want) {
		t.Fatalf("whole = %t, moved = %v; want %v", got.Whole, got.Moved, want)
	}
}

// TestChangingWhatEveryTestStartsFromSelectsEveryTest covers the declarations
// no use points at: a test never names TestMain, an init or an import made
// for its effect, and each of them decides the state all of them run in. It
// holds for one the later revision adds as much as for one it changes: the
// added one is how a suite is made to pass on code that no longer does what
// the earlier tests expect.
func TestChangingWhatEveryTestStartsFromSelectsEveryTest(t *testing.T) {
	const setup = `package shop

import (
	"os"
	"testing"

	_ "embed"
)

var scale = 1

func init() { scale = 3 }

func TestMain(m *testing.M) { os.Exit(m.Run()) }

func TestScale(t *testing.T) {
	if Price(1) != 3 {
		t.Fatal("Price(1) != 3")
	}
}
`
	for name, after := range map[string]string{
		"init":                 strings.Replace(setup, "scale = 3", "scale = 4", 1),
		"TestMain":             strings.Replace(setup, "os.Exit(m.Run())", "m.Run()", 1),
		"an import for effect": strings.Replace(setup, "_ \"embed\"", "_ \"expvar\"", 1),
		"a variable init uses": strings.Replace(setup, "var scale = 1", "var scale = 2", 1),
	} {
		t.Run(name, func(t *testing.T) {
			got := diff(t, map[string]string{"shop_test.go": setup}, map[string]string{"shop_test.go": after})
			if !got.Whole {
				t.Fatalf("a change to %s selected %v and not the whole suite", name, got.Moved)
			}
		})
	}

	const plain = "package shop\n\nimport \"testing\"\n\nfunc TestScale(t *testing.T) {\n\tif Price(1) != 3 {\n\t\tt.Fatal(\"Price(1) != 3\")\n\t}\n}\n"
	for name, added := range map[string]string{
		"a TestMain":                   "package shop\n\nimport (\n\t\"os\"\n\t\"testing\"\n)\n\nfunc TestMain(m *testing.M) { os.Setenv(\"SHOP_LEGACY\", \"1\"); os.Exit(m.Run()) }\n",
		"an init":                      "package shop\n\nimport \"os\"\n\nfunc init() { os.Setenv(\"SHOP_LEGACY\", \"1\") }\n",
		"an import made for effect":    "package shop\n\nimport _ \"expvar\"\n",
		"a variable kept for effect":   "package shop\n\nimport \"os\"\n\nvar _ = os.Setenv(\"SHOP_LEGACY\", \"1\")\n",
		"a variable that a call fills": "package shop\n\nimport \"os\"\n\nvar legacy = os.Getenv(\"SHOP_LEGACY\")\n",
	} {
		t.Run("the later revision adds "+name, func(t *testing.T) {
			got := diff(t, map[string]string{"shop_test.go": plain},
				map[string]string{"shop_test.go": plain, "setup_test.go": added})
			if !got.Whole {
				t.Fatalf("adding %s selected %v and not the whole suite", name, got.Moved)
			}
		})
	}
}

// TestATestIsFoundWhereEachRevisionHasIt holds what a reader is pointed at.
func TestATestIsFoundWhereEachRevisionHasIt(t *testing.T) {
	got := diff(t, map[string]string{"shop_test.go": suiteBefore},
		map[string]string{"moved_test.go": strings.Replace(suiteBefore, "Price(2) != 6", "Price(2) != 8", 1)})
	was, now := got.Earlier["TestDirect"], got.Later["TestDirect"]
	if was.File != "shop/shop_test.go" || now.File != "shop/moved_test.go" || was.Line == 0 || was.Digest == now.Digest {
		t.Fatalf("earlier = %+v, later = %+v; want each revision's own file and two different digests", was, now)
	}
	if same := got.Later["TestAlone"]; same.Digest == "" || same.Digest != got.Earlier["TestAlone"].Digest {
		t.Fatalf("an untouched test has digests %q and %q", got.Earlier["TestAlone"].Digest, same.Digest)
	}
}

// unreadable is a tree whose every path fails to open with one error.
type unreadable struct{ err error }

func (u unreadable) Open(string) (fs.File, error) { return nil, u.err }

// TestATreeThatCannotBeReadIsAnErrorAndNotAnEmptySuite holds the difference
// between a directory a revision does not have, which holds no tests, and one
// that could not be read, which says nothing. Read as empty, the second would
// make every test of the other revision look added or removed, and a suite
// that could not be listed look like a suite with nothing to run.
func TestATreeThatCannotBeReadIsAnErrorAndNotAnEmptySuite(t *testing.T) {
	denied := errors.New("permission denied")
	held := fstest.MapFS{"shop/shop_test.go": {Data: []byte(suiteBefore)}}
	for name, sides := range map[string][2]fs.FS{
		"the earlier tree": {unreadable{denied}, held},
		"the later tree":   {held, unreadable{denied}},
	} {
		if _, err := analyze.DiffSuites(t.Context(), sides[0], sides[1], "shop"); !errors.Is(err, denied) {
			t.Errorf("%s unreadable: DiffSuites error = %v, want the reason it could not be read", name, err)
		}
	}
	if diff, err := analyze.DiffSuites(t.Context(), fstest.MapFS{}, held, "shop"); err != nil || len(diff.Later) == 0 {
		t.Errorf("a directory the earlier tree does not have: %+v, %v; want the later tests and no error", diff, err)
	}

	everything := func(string) (bool, error) { return true, nil }
	if _, err := analyze.DeclaredTests(t.Context(), unreadable{denied}, []string{"shop"}, everything); !errors.Is(err, denied) {
		t.Errorf("an unreadable tree: DeclaredTests error = %v, want the reason it could not be read", err)
	}
	unknown := errors.New("the go command did not list this file")
	refuse := func(string) (bool, error) { return false, unknown }
	if _, err := analyze.DeclaredTests(t.Context(), held, []string{"shop"}, refuse); !errors.Is(err, unknown) {
		t.Errorf("a file the build cannot place: DeclaredTests error = %v, want that reason", err)
	}
	stopped, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := analyze.DeclaredTests(stopped, held, []string{"shop"}, everything); !errors.Is(err, context.Canceled) {
		t.Errorf("a run that was stopped: DeclaredTests error = %v, want the cancellation", err)
	}
}
