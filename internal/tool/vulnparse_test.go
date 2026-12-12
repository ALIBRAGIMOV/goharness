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

// TestAPlatformBoundVulnerabilitySaysWhichPlatforms holds the finding to the
// entry's own limits. A source scan reports every platform's vulnerabilities,
// since source can be built for any of them, and one that exists only on
// Windows read on a Mac as a finding the gate made up.
func TestAPlatformBoundVulnerabilitySaysWhichPlatforms(t *testing.T) {
	t.Parallel()
	const stream = `
{"osv":{"id":"GO-2099-0003","summary":"directory walk escapes its root","affected":[{"ecosystem_specific":{"imports":[
  {"path":"os","goos":["windows"],"symbols":["Root.MkdirAll"]},
  {"path":"internal/syscall/windows","goos":["windows"]}]}}]}}
{"finding":{"osv":"GO-2099-0003","fixed_version":"v1.27.2","trace":[
  {"module":"stdlib","version":"v1.27.0","package":"os","function":"MkdirAll","receiver":"*Root"},
  {"module":"example.com/app","package":"example.com/app","function":"main","position":{"filename":"main.go","line":9}}]}}
{"osv":{"id":"GO-2099-0004","summary":"everywhere","affected":[{"ecosystem_specific":{"imports":[{"path":"net/http"}]}}]}}
{"finding":{"osv":"GO-2099-0004","fixed_version":"v1.27.2","trace":[
  {"module":"stdlib","version":"v1.27.0","package":"net/http","function":"Serve"},
  {"module":"example.com/app","package":"example.com/app","function":"main","position":{"filename":"main.go","line":10}}]}}
`
	findings, err := parseVulnStream(stream)
	if err != nil || len(findings) != 2 {
		t.Fatalf("parseVulnStream = %+v, %v; want two findings", findings, err)
	}
	if got := findings[0].Platforms; !slices.Equal(got, []string{"windows"}) {
		t.Errorf("%s platforms = %v, want windows only", findings[0].OSV, got)
	}
	if got := findings[1].Platforms; len(got) != 0 {
		t.Errorf("%s platforms = %v, want none: it is not bound to one", findings[1].OSV, got)
	}
}
