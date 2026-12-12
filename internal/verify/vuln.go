package verify

import (
	"fmt"
	"strings"

	"github.com/ALIBRAGIMOV/goharness/internal/evidence"
	"github.com/ALIBRAGIMOV/goharness/internal/policy"
	"github.com/ALIBRAGIMOV/goharness/internal/repo"
	"github.com/ALIBRAGIMOV/goharness/internal/tool"
)

// moduleFile is where every vulnerability finding is placed.
//
// A vulnerability lives in a module the build selected, and go.mod is the file
// that selects it; for the standard library the toolchain line is the nearest
// thing the module has to a selection. The scanner's own position is a file in
// GOROOT or the module cache, which is outside the tree, differs between two
// machines, and names nothing the author can edit.
const moduleFile = "go.mod"

// vulnAnchors is where in go.mod each vulnerable module is decided.
type vulnAnchors struct {
	requirements map[string]int
	toolchain    int
}

func readVulnAnchors(goMod string) vulnAnchors {
	anchors := vulnAnchors{requirements: map[string]int{}}
	for _, req := range repo.ParseRequirements(goMod) {
		anchors.requirements[req.Path] = req.Line
	}
	goLine := 0
	for n, raw := range strings.Split(goMod, "\n") {
		fields := strings.Fields(raw)
		if len(fields) != 2 {
			continue
		}
		switch fields[0] {
		case "toolchain":
			anchors.toolchain = n + 1
		case "go":
			goLine = n + 1
		}
	}
	if anchors.toolchain == 0 {
		anchors.toolchain = goLine
	}
	return anchors
}

// lineFor is the go.mod line that decides one module's version, zero when the
// file does not name it, which is a requirement the go command resolved through
// another module's graph.
func (a vulnAnchors) lineFor(module string) int {
	if module == tool.StdlibModule {
		return a.toolchain
	}
	return a.requirements[module]
}

// vulnEvidence reports one reachable vulnerability as one finding.
//
// The identity is the vulnerability and the module, and nothing about how the
// code reaches it. Call sites move with every edit; a finding named by them
// would be new each time a caller was added and fixed each time one was
// removed, while the upgrade that closes it never changed.
func (t *target) vulnEvidence(f tool.VulnFinding, anchors vulnAnchors) evidence.Evidence {
	e := t.newEvidence(policy.RuleGovulncheck, "golang.org/x/vuln", tool.XVulnVersion(),
		evidence.SeverityError, moduleFile, anchors.lineFor(f.Module), 0, "", vulnMessage(f))
	e.Identity = policy.RuleGovulncheck + " " + f.OSV + " " + f.Module
	if f.Module != tool.StdlibModule && f.Fixed != "" {
		e.Fix = &evidence.Remediation{
			Command: "go get " + f.Module + "@" + f.Fixed,
			Summary: "requires the first release without the vulnerability; run go mod tidy afterwards",
		}
	}
	return e
}

func vulnMessage(f tool.VulnFinding) string {
	var b strings.Builder
	b.WriteString(f.OSV)
	if f.Summary != "" {
		b.WriteString(": " + f.Summary)
	}
	b.WriteString("; " + vulnerableModule(f))
	if len(f.Platforms) > 0 {
		b.WriteString(" built for " + strings.Join(f.Platforms, " or "))
	}
	switch len(f.Sites) {
	case 0:
		b.WriteString(" is reachable from this module")
	default:
		fmt.Fprintf(&b, " is reached from %d call site(s) in this module, the first at %s:%d",
			len(f.Sites), f.Sites[0].File, f.Sites[0].Line)
	}
	b.WriteString("; " + vulnRemedy(f))
	return b.String()
}

func vulnerableModule(f tool.VulnFinding) string {
	if f.Module == tool.StdlibModule {
		return f.Package + " of the standard library at " + goRelease(f.Found)
	}
	return strings.TrimSpace(f.Module + " " + f.Found)
}

func vulnRemedy(f tool.VulnFinding) string {
	switch {
	case f.Fixed == "":
		return "no release fixes it yet"
	case f.Module == tool.StdlibModule:
		return "fixed in " + goRelease(f.Fixed) + ", so install that toolchain or a later one"
	default:
		return "fixed in " + f.Fixed
	}
}

// goRelease spells a standard-library version the way the toolchain names
// itself: the scanner writes v1.27.4 for go1.27.4.
func goRelease(version string) string {
	if rest, ok := strings.CutPrefix(version, "v"); ok {
		return "go" + rest
	}
	return version
}
