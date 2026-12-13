package change

import "testing"

// TestHunkHeadersThatWriteNothingAreNotSpans covers the shapes a diff produces
// that added no line: a pure deletion, and a file the head tree does not have.
func TestHunkHeadersThatWriteNothingAreNotSpans(t *testing.T) {
	t.Parallel()
	diff := "diff --git a/lib/gone.go b/lib/gone.go\n" +
		"--- a/lib/gone.go\n+++ /dev/null\n@@ -1,4 +0,0 @@\n" +
		"diff --git a/lib/lib.go b/lib/lib.go\n" +
		"--- a/lib/lib.go\n+++ b/lib/lib.go\n@@ -8,2 +7,0 @@\n@@ -20,0 +19,3 @@\n"
	spans := parseUnifiedHunks(diff, "")
	if _, ok := spans["lib/gone.go"]; ok {
		t.Fatalf("a deleted file carries spans: %v", spans)
	}
	if got := spans["lib/lib.go"]; len(got) != 1 || got[0] != (LineRange{Start: 19, End: 21}) {
		t.Fatalf("spans for the edited file = %v, want one span 19-21", got)
	}
}

// TestAPathGitQuotesIsReadAsThePath pins the form a path takes when git
// cannot print it plainly even with path quoting off: a name holding a quote
// or a tab. The record is read back to the path, in a status line, a bare
// listing and a diff header alike.
func TestAPathGitQuotesIsReadAsThePath(t *testing.T) {
	entry, ok := parseNameStatus("R100\t\"lib/a \\\"b\\\".go\"\tlib/größe.go")
	if !ok || entry.OldPath != `lib/a "b".go` || entry.Path != "lib/größe.go" || entry.Status != StatusRenamed {
		t.Fatalf("entry = %+v, %t; want the rename with both paths as the files are named", entry, ok)
	}
	if got := unquoted(`"lib/caf\303\251.txt"`); got != "lib/café.txt" {
		t.Errorf("unquoted = %q, want the escaped bytes read back", got)
	}
	if got := unquoted("lib/plain.go"); got != "lib/plain.go" {
		t.Errorf("unquoted = %q, want a plain path left alone", got)
	}
	spans := parseUnifiedHunks("+++ \"b/lib/a\\tb.go\"\n@@ -1,0 +2,3 @@\n", "")
	if len(spans["lib/a\tb.go"]) != 1 {
		t.Errorf("spans = %v, want the hunk under the file's own name", spans)
	}
}
