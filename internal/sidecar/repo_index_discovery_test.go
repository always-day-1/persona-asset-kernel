package sidecar

import "github.com/always-day-1/persona-asset-kernel/internal/redaction"

// candidatePaths is a test-only projection of a discovery result back into the
// legacy source/data path lists. Production gate construction consumes
// disc.Candidates directly (see buildRepoGate); red-team and index tests still
// assert on the split counts, so the projection lives with the tests.
func (d repoIndexDiscovery) candidatePaths() (source, data []string) {
	for _, c := range d.Candidates {
		if c.Class == redaction.ClassSource {
			source = append(source, c.Path)
		} else {
			data = append(data, c.Path)
		}
	}
	return source, data
}
