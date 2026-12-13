package analyze_test

import (
	"slices"
	"testing"
	"testing/fstest"

	"github.com/ALIBRAGIMOV/goharness/internal/analyze"
)

func TestDeclaredTestsAreTheOnesTheGoCommandRuns(t *testing.T) {
	tree := fstest.MapFS{
		"shop/shop_test.go": {Data: []byte(`package shop

import "testing"

func TestPrice(t *testing.T)         {}
func Test(t *testing.T)              {}
func TestÉtat(t *testing.T)          {}
func Testify(t *testing.T)           {}
func TestHelper(t *testing.T, n int) {}
func TestReturns(t *testing.T) error { return nil }
func TestBench(b *testing.B)         {}
func TestMain(m *testing.M)          {}
func BenchmarkPrice(b *testing.B)    {}
func ExamplePrice()                  {}
func FuzzPrice(f *testing.F)         {}
func FuzzHelper(t *testing.T)        {}

func ExamplePrice_stated() {
	// Output: 3
}

type suite struct{}

func (suite) TestMethod(t *testing.T) {}
`)},
		"shop/ext_test.go": {Data: []byte("package shop_test\n\nimport \"testing\"\n\nfunc TestExternal(t *testing.T) {}\n")},
		"shop/race_test.go": {Data: []byte(
			"//go:build race\n\npackage shop\n\nimport \"testing\"\n\nfunc TestOnlyUnderRace(t *testing.T) {}\n")},
		"shop/norace_test.go": {Data: []byte(
			"//go:build !race\n\npackage shop\n\nimport \"testing\"\n\nfunc TestNeverUnderRace(t *testing.T) {}\n")},
		"shop/other_plan9_test.go": {Data: []byte("package shop\n\nimport \"testing\"\n\nfunc TestElsewhere(t *testing.T) {}\n")},
		"shop/broken_test.go":      {Data: []byte("package shop\n\nfunc TestBroken(")},
		"shop/shop.go":             {Data: []byte("package shop\n")},
		"other/other_test.go":      {Data: []byte("package other\n\nimport \"testing\"\n\nfunc TestOther(t *testing.T) {}\n")},
	}
	names := func(tags ...string) []string {
		t.Helper()
		raced := slices.Contains(tags, "race")
		// The go command's answer for a build without the detector stands in
		// here as every file but the two the platform or the parser leaves
		// out; the race tag then moves the two files it decides.
		built := func(rel string) (bool, error) {
			without, only, err := analyze.RaceConstraint(tree, rel)
			if err != nil || rel == "shop/other_plan9_test.go" {
				return false, err
			}
			if raced {
				return !without, nil
			}
			return !only, nil
		}
		declared, err := analyze.DeclaredTests(t.Context(), tree, []string{"shop"}, built)
		if err != nil {
			t.Fatalf("DeclaredTests: %v", err)
		}
		var out []string
		for _, d := range declared {
			if d.Dir != "shop" || d.Line == 0 {
				t.Errorf("declared test %+v, want its directory and line", d)
			}
			out = append(out, d.Name)
		}
		slices.Sort(out)
		return out
	}

	plain := []string{"ExamplePrice_stated", "FuzzPrice", "Test", "TestExternal", "TestNeverUnderRace", "TestPrice", "TestÉtat"}
	if got := names(); !slices.Equal(got, plain) {
		t.Errorf("without tags = %v, want %v", got, plain)
	}
	raced := []string{"ExamplePrice_stated", "FuzzPrice", "Test", "TestExternal", "TestOnlyUnderRace", "TestPrice", "TestÉtat"}
	if got := names("race"); !slices.Equal(got, raced) {
		t.Errorf("under the race tag = %v, want %v", got, raced)
	}
}
