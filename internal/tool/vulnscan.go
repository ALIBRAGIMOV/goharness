package tool

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"maps"
	"runtime/debug"
	"slices"
	"strings"

	"golang.org/x/vuln/scan"
)

// XVulnModulePath is the module providing the embedded scanner.
const XVulnModulePath = "golang.org/x/vuln"

// XVulnPin is the version required in go.mod. It is only a fallback: build
// info is the authority whenever it is available, and it always is in the
// released binary. Test binaries carry no dependency list, so a test keeps this
// constant honest by comparing it with go.mod.
const XVulnPin = "v1.7.0"

// vulnerabilitiesFoundExit is govulncheck's exit status when it completes
// successfully and has something to report. It is a finding, not a failure.
const vulnerabilitiesFoundExit = 3

// XVulnVersion reports the version of the embedded scanner linked into this
// binary. Build info is the authority, so the reported version can never drift
// from what is actually linked; the pin is used only where the toolchain omits
// the dependency list, which is the case for test binaries.
func XVulnVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return XVulnPin
	}
	for _, dep := range info.Deps {
		if dep.Path == XVulnModulePath {
			return dep.Version
		}
	}
	return XVulnPin
}

// StdlibModule is the name the scanner gives the standard library.
const StdlibModule = "stdlib"

// VulnFinding is one vulnerability the scanned module can reach.
//
// The unit is the vulnerability in a module, never a call path. The scanner
// reports one trace per vulnerable symbol and per route to it, so eleven
// vulnerable releases of the standard library arrive as two hundred traces; the
// remedy for all of them is one upgrade, and a report that prints the traces
// buries the eleven decisions under the two hundred rows.
type VulnFinding struct {
	OSV     string
	Summary string
	// Module is the vulnerable module's path, or StdlibModule.
	Module string
	// Found and Fixed are the version in the build and the first one without the
	// vulnerability, as the scanner spells them; Fixed is empty when no release
	// fixes it yet.
	Found string
	Fixed string
	// Package is the vulnerable package, the lexically first when several are.
	Package string
	// Sites are the places in the scanned module the vulnerable code is reached
	// from, sorted by file then line and without repeats.
	Sites []VulnSite
	// Platforms are the GOOS values the vulnerability exists on, from its
	// entry; empty means every platform. A source scan reports it whatever
	// the platform, because source can be built for any of them.
	Platforms []string
}

// VulnSite is one position in the scanned module that reaches vulnerable code.
type VulnSite struct {
	File string
	Line int
}

type vulnMessage struct {
	OSV *struct {
		ID       string `json:"id"`
		Summary  string `json:"summary"`
		Affected []struct {
			Ecosystem struct {
				Imports []struct {
					Path string   `json:"path"`
					GOOS []string `json:"goos"`
				} `json:"imports"`
			} `json:"ecosystem_specific"`
		} `json:"affected"`
	} `json:"osv"`
	Finding *struct {
		OSV          string      `json:"osv"`
		FixedVersion string      `json:"fixed_version"`
		Trace        []vulnFrame `json:"trace"`
	} `json:"finding"`
}

type vulnFrame struct {
	Module   string `json:"module"`
	Version  string `json:"version"`
	Package  string `json:"package"`
	Function string `json:"function"`
	Position *struct {
		Filename string `json:"filename"`
		Line     int    `json:"line"`
	} `json:"position"`
}

// RunVulnScan scans a module in process against a local database snapshot.
//
// The scanner is a library dependency, not an executable: there is no PATH
// lookup and no subprocess. The database is addressed as a file URL so the scan
// is strictly offline, and -C selects the directory without touching the
// process working directory, which keeps concurrent checks independent.
//
// goVersion decides which standard-library vulnerabilities apply and must be
// passed explicitly. Left out of the environment, x/vuln resolves it by running
// `go env GOVERSION` with neither a directory nor an environment of its own,
// which reads the harness's own working directory and the operator's raw shell:
// the same commit then scans against a different standard library depending on
// where the operator was standing, and under-reports in whichever of the two is
// wrong. Naming it here is what makes the security evidence a function of the
// repository rather than of the invocation.
func RunVulnScan(ctx context.Context, dir, dbURL, goVersion string, patterns []string) ([]VulnFinding, error) {
	if goVersion == "" {
		return nil, errors.New("vulnerability scan: the scanned Go version was not resolved")
	}
	args := []string{"-C", dir, "-format", "json", "-mode", "source", "-db", dbURL}
	args = append(args, patterns...)

	var stdout, stderr bytes.Buffer
	cmd := scan.Command(ctx, args...)
	cmd.Env = append(VerificationEnv(nil), "GOVERSION="+goVersion)
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("starting the vulnerability scan: %w", err)
	}
	err := cmd.Wait()
	if err != nil && !isVulnerabilitiesFound(err) {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, fmt.Errorf("vulnerability scan: %w", ctxErr)
		}
		return nil, fmt.Errorf("vulnerability scan failed: %w (%s)",
			err, strings.TrimSpace(firstLines(stderr.String(), 10)))
	}
	return parseVulnStream(stdout.String())
}

// isVulnerabilitiesFound reports whether an error is only the scanner's way of
// saying it found something.
func isVulnerabilitiesFound(err error) bool {
	var coded interface{ ExitCode() int }
	return errors.As(err, &coded) && coded.ExitCode() == vulnerabilitiesFoundExit
}

// parseVulnStream groups the scanner's traces into one finding per
// vulnerability and module.
//
// Only a trace that names a function counts: the scanner also reports a module
// that is merely required and a package that is merely imported, and neither
// is reachable code. Order is by vulnerability then module, so two runs over
// one tree produce one list.
func parseVulnStream(stdout string) ([]VulnFinding, error) {
	dec := jsontext.NewDecoder(strings.NewReader(stdout))
	summaries := map[string]string{}
	platforms := map[string][]string{}
	grouped := map[string]*VulnFinding{}
	for {
		var msg vulnMessage
		if err := json.UnmarshalDecode(dec, &msg); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("decoding the vulnerability scan output: %w", err)
		}
		if msg.OSV != nil {
			summaries[msg.OSV.ID] = msg.OSV.Summary
			for _, affected := range msg.OSV.Affected {
				for _, imp := range affected.Ecosystem.Imports {
					platforms[msg.OSV.ID+"\x00"+imp.Path] = imp.GOOS
				}
			}
		}
		if msg.Finding == nil || len(msg.Finding.Trace) == 0 || msg.Finding.Trace[0].Function == "" {
			continue
		}
		vulnerable := msg.Finding.Trace[0]
		key := msg.Finding.OSV + "\x00" + vulnerable.Module
		finding, seen := grouped[key]
		if !seen {
			finding = &VulnFinding{
				OSV: msg.Finding.OSV, Module: vulnerable.Module,
				Found: vulnerable.Version, Fixed: msg.Finding.FixedVersion, Package: vulnerable.Package,
			}
			grouped[key] = finding
		}
		if vulnerable.Package < finding.Package {
			finding.Package = vulnerable.Package
		}
		if site, ok := callSite(msg.Finding.Trace); ok && !slices.Contains(finding.Sites, site) {
			finding.Sites = append(finding.Sites, site)
		}
	}
	findings := make([]VulnFinding, 0, len(grouped))
	for _, key := range slices.Sorted(maps.Keys(grouped)) {
		finding := *grouped[key]
		finding.Summary = summaries[finding.OSV]
		finding.Platforms = slices.Sorted(slices.Values(platforms[finding.OSV+"\x00"+finding.Package]))
		slices.SortFunc(finding.Sites, func(a, b VulnSite) int {
			return cmp.Or(strings.Compare(a.File, b.File), cmp.Compare(a.Line, b.Line))
		})
		findings = append(findings, finding)
	}
	return findings, nil
}

// callSite is the frame of the scanned module nearest the vulnerable code. A
// trace runs from the vulnerable symbol outward, and the scanner gives a
// version to every module but the ones under scan, whose positions it reports
// relative to their own root.
func callSite(trace []vulnFrame) (VulnSite, bool) {
	for _, frame := range trace {
		if frame.Version != "" || frame.Module == StdlibModule || frame.Position == nil {
			continue
		}
		if frame.Position.Filename == "" {
			continue
		}
		return VulnSite{File: frame.Position.Filename, Line: frame.Position.Line}, true
	}
	return VulnSite{}, false
}
