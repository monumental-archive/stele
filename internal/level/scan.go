package level

import "strings"

// Scan is what scanning the inventories of a repository's publish
// surfaces came to: no scan ran, which is the zero Scan, a scan failed,
// or every scan completed, with what they found between them.
//
// A failure stands whatever the other surfaces came to: findings nobody
// could count make the count of the rest a part of the answer, and a
// part is not reported as the whole.
type Scan struct {
	completed         bool
	findings, decided int
	failures          []string
}

// Complete records one surface whose every inventory was scanned: the
// advisory findings over them, and how many of those carry a published
// decision.
func (s *Scan) Complete(findings, decided int) {
	s.completed = true
	s.findings += findings
	s.decided += decided
}

// Fail records one surface whose inventories were not all scanned,
// naming what failed.
func (s *Scan) Fail(what string) { s.failures = append(s.failures, what) }

// failure names every scan that failed, and is empty when none did.
func (s *Scan) failure() string { return strings.Join(s.failures, "; ") }
