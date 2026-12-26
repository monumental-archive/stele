package osv

import (
	"errors"
	"fmt"

	"github.com/monumental-archive/stele/internal/jsonx"
)

// Report is what one scan found. The zero Report is a scan that found
// nothing; a report that could not be read is an error, never one of
// these.
type Report struct {
	// Findings are in the scanner's own order, one for each advisory it
	// printed against each package.
	Findings []Finding
}

// Finding is one advisory against one package, in the scanner's
// spelling of each.
type Finding struct {
	Advisory  string
	Ecosystem string
	Package   string
	Version   string
	// Fixable reports whether the advisory names a version that fixes
	// it.
	Fixable bool
}

// printed is the scanner's output shape. Foreign — somebody else's
// evolving schema — so it is read leniently; what a report cannot be
// without is Results, which a clean scan prints empty.
type printed struct {
	Results *[]struct {
		Packages []struct {
			Package struct {
				Name      string `json:"name"`
				Version   string `json:"version"`
				Ecosystem string `json:"ecosystem"`
			} `json:"package"`
			Vulnerabilities []vulnerability `json:"vulnerabilities"`
		} `json:"packages"`
	} `json:"results"`
}

type vulnerability struct {
	ID       string `json:"id"`
	Affected []struct {
		Ranges []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

// ReadReport reads what the scanner printed. It is the one reader of
// that format, for the scanner run here and for a test's recorded bytes.
func ReadReport(raw []byte) (*Report, error) {
	doc, err := jsonx.DecodeForeign[printed](raw)
	if err != nil {
		return nil, fmt.Errorf("osv: the scanner's report: %w", err)
	}

	if doc.Results == nil {
		return nil, errors.New("osv: the scanner's report has no results field")
	}

	report := &Report{}

	for _, result := range *doc.Results {
		for _, pkg := range result.Packages {
			for _, vuln := range pkg.Vulnerabilities {
				report.Findings = append(report.Findings, Finding{
					Advisory:  vuln.ID,
					Ecosystem: pkg.Package.Ecosystem,
					Package:   pkg.Package.Name,
					Version:   pkg.Package.Version,
					Fixable:   vuln.fixable(),
				})
			}
		}
	}

	return report, nil
}

// fixable reports whether the advisory names any version that fixes
// it. A `fixed` event anywhere in any affected range is a published
// remediation; its absence everywhere means there is nothing to
// upgrade to.
func (v vulnerability) fixable() bool {
	for _, a := range v.Affected {
		for _, r := range a.Ranges {
			for _, e := range r.Events {
				if e.Fixed != "" {
					return true
				}
			}
		}
	}

	return false
}
