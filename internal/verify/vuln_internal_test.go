package verify

import (
	"strings"
	"testing"

	"github.com/ALIBRAGIMOV/goharness/internal/tool"
)

const anchoredGoMod = `module example.com/app

go 1.27

toolchain go1.27.0

require (
	example.com/dep v1.0.0
	example.com/other v0.3.0 // indirect
)
`

func TestVulnerabilityIsPlacedWhereItsVersionIsDecided(t *testing.T) {
	t.Parallel()
	anchors := readVulnAnchors(anchoredGoMod)
	tree := &target{}

	stdlib := tree.vulnEvidence(tool.VulnFinding{
		OSV: "GO-2099-0001", Summary: "header parsing reads past the buffer",
		Module: tool.StdlibModule, Found: "v1.27.0", Fixed: "v1.27.4", Package: "net/http",
		Sites: []tool.VulnSite{{File: "server/serve.go", Line: 31}, {File: "worker/run.go", Line: 8}},
	}, anchors)
	if stdlib.File != "go.mod" || stdlib.Line != 5 {
		t.Errorf("standard-library finding sits at %s:%d, want go.mod:5, the toolchain line", stdlib.File, stdlib.Line)
	}
	for _, want := range []string{"GO-2099-0001", "go1.27.0", "2 call site(s)", "server/serve.go:31", "fixed in go1.27.4"} {
		if !strings.Contains(stdlib.Message, want) {
			t.Errorf("standard-library message %q does not say %q", stdlib.Message, want)
		}
	}
	if stdlib.Fix != nil {
		t.Errorf("standard-library finding carries the command %q; no command installs a toolchain", stdlib.Fix.Command)
	}

	dep := tree.vulnEvidence(tool.VulnFinding{
		OSV: "GO-2099-0002", Module: "example.com/dep", Found: "v1.0.0", Fixed: "v1.0.1",
		Sites: []tool.VulnSite{{File: "main.go", Line: 3}},
	}, anchors)
	if dep.File != "go.mod" || dep.Line != 8 {
		t.Errorf("dependency finding sits at %s:%d, want go.mod:8, its require line", dep.File, dep.Line)
	}
	if dep.Fix == nil || dep.Fix.Command != "go get example.com/dep@v1.0.1" {
		t.Errorf("dependency finding fix = %+v, want the go get that reaches v1.0.1", dep.Fix)
	}
}

// TestVulnerabilityKeepsItsNameWhenCallersMove holds the comparison: a finding
// named by its call sites reads as introduced whenever a caller is added, and
// the base revision could already reach the same vulnerable release.
func TestVulnerabilityKeepsItsNameWhenCallersMove(t *testing.T) {
	t.Parallel()
	anchors := readVulnAnchors(anchoredGoMod)
	tree := &target{}
	finding := tool.VulnFinding{
		OSV: "GO-2099-0001", Module: tool.StdlibModule, Found: "v1.27.0", Fixed: "v1.27.4",
		Sites: []tool.VulnSite{{File: "server/serve.go", Line: 31}},
	}
	before := tree.vulnEvidence(finding, anchors)
	finding.Sites = append(finding.Sites, tool.VulnSite{File: "worker/run.go", Line: 8})
	after := tree.vulnEvidence(finding, anchors)

	if before.Identity == "" || before.Identity != after.Identity {
		t.Errorf("identity moved from %q to %q when a call site was added, want one stable name", before.Identity, after.Identity)
	}
	if before.File != after.File || before.Package != after.Package {
		t.Errorf("placement moved from %s (%s) to %s (%s) when a call site was added",
			before.File, before.Package, after.File, after.Package)
	}
}

func TestAPlatformBoundVulnerabilityNamesItsPlatformInTheMessage(t *testing.T) {
	t.Parallel()
	f := tool.VulnFinding{
		OSV: "GO-2099-0003", Summary: "directory walk escapes its root", Module: tool.StdlibModule,
		Found: "v1.27.0", Fixed: "v1.27.2", Package: "os", Platforms: []string{"windows"},
		Sites: []tool.VulnSite{{File: "main.go", Line: 9}},
	}
	if got := vulnMessage(f); !strings.Contains(got, "os of the standard library at go1.27.0 built for windows is reached") {
		t.Errorf("vulnMessage = %q, want the platform named", got)
	}
	f.Platforms = nil
	if got := vulnMessage(f); strings.Contains(got, "built for") {
		t.Errorf("vulnMessage = %q, want no platform for a vulnerability bound to none", got)
	}
}
