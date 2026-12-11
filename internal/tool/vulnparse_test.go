package tool

import (
	"slices"
	"testing"
)

// vulnStream is what the scanner prints for one vulnerability the scanned
// module reaches by two routes, one of them twice, preceded by the module-level
// and package-level records it also emits for the same vulnerability.
const vulnStream = `
{"osv":{"id":"GO-2099-0001","summary":"header parsing reads past the buffer"}}
{"finding":{"osv":"GO-2099-0001","fixed_version":"v1.27.4","trace":[{"module":"stdlib","version":"v1.27.0"}]}}
{"finding":{"osv":"GO-2099-0001","fixed_version":"v1.27.4","trace":[{"module":"stdlib","version":"v1.27.0","package":"net/http"}]}}
{"finding":{"osv":"GO-2099-0001","fixed_version":"v1.27.4","trace":[
  {"module":"stdlib","version":"v1.27.0","package":"net/http","function":"ReadRequest","position":{"filename":"src/net/http/request.go","line":40}},
  {"module":"example.com/app","package":"example.com/app/server","function":"Serve","position":{"filename":"server/serve.go","line":31}}]}}
{"finding":{"osv":"GO-2099-0001","fixed_version":"v1.27.4","trace":[
  {"module":"stdlib","version":"v1.27.0","package":"net/http","function":"ReadRequest","position":{"filename":"src/net/http/request.go","line":40}},
  {"module":"stdlib","version":"v1.27.0","package":"bufio","function":"Read","position":{"filename":"src/bufio/bufio.go","line":7}},
  {"module":"example.com/app","package":"example.com/app/client","function":"Fetch","position":{"filename":"client/fetch.go","line":12}},
  {"module":"example.com/app","package":"example.com/app","function":"main","position":{"filename":"main.go","line":9}}]}}
{"finding":{"osv":"GO-2099-0001","fixed_version":"v1.27.4","trace":[
  {"module":"stdlib","version":"v1.27.0","package":"mime","function":"ParseMediaType","position":{"filename":"src/mime/mediatype.go","line":88}},
  {"module":"example.com/app","package":"example.com/app/server","function":"Serve","position":{"filename":"server/serve.go","line":31}}]}}
`

func TestVulnStreamIsOneFindingPerVulnerability(t *testing.T) {
	t.Parallel()
	findings, err := parseVulnStream(vulnStream)
	if err != nil {
		t.Fatalf("parseVulnStream: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("parseVulnStream gave %d findings for one vulnerability, want 1: %+v", len(findings), findings)
	}
	got := findings[0]
	if got.OSV != "GO-2099-0001" || got.Module != StdlibModule || got.Found != "v1.27.0" || got.Fixed != "v1.27.4" {
		t.Errorf("finding = %s in %s %s fixed %s, want GO-2099-0001 in stdlib v1.27.0 fixed v1.27.4",
			got.OSV, got.Module, got.Found, got.Fixed)
	}
	if got.Summary != "header parsing reads past the buffer" {
		t.Errorf("finding summary = %q, want the database summary", got.Summary)
	}
	if got.Package != "mime" {
		t.Errorf("finding package = %q, want mime, the lexically first vulnerable package", got.Package)
	}
	want := []VulnSite{{File: "client/fetch.go", Line: 12}, {File: "server/serve.go", Line: 31}}
	if !slices.Equal(got.Sites, want) {
		t.Errorf("finding sites = %v, want %v: the nearest frame of the scanned module, once each, sorted", got.Sites, want)
	}
}

func TestVulnStreamIgnoresWhatIsOnlyImported(t *testing.T) {
	t.Parallel()
	const imported = `
{"osv":{"id":"GO-2099-0002","summary":"unused decoder overflows"}}
{"finding":{"osv":"GO-2099-0002","trace":[{"module":"example.com/dep","version":"v1.0.0"}]}}
{"finding":{"osv":"GO-2099-0002","trace":[{"module":"example.com/dep","version":"v1.0.0","package":"example.com/dep/codec"}]}}
`
	findings, err := parseVulnStream(imported)
	if err != nil {
		t.Fatalf("parseVulnStream: %v", err)
	}
	if len(findings) != 0 {
		t.Fatalf("parseVulnStream reported %+v for a vulnerability no code reaches, want none", findings)
	}
}
