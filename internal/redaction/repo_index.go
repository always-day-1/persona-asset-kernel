package redaction

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
)

// IndexClass is the risk/budget class of one discovered index candidate.
type IndexClass string

const (
	ClassSource     IndexClass = "source"
	ClassDataSecret IndexClass = "data.secret"
	ClassDataConfig IndexClass = "data.config"
	ClassDataTrace  IndexClass = "data.trace"
)

// IndexCandidate is one file the indexer would read. Metadata (size/class) is
// collected before content reads so the byte budget can be planned deterministically.
// Paths stay local to the process and must never reach receipts or logs.
type IndexCandidate struct {
	Path  string
	Rel   string
	Size  int64
	Class IndexClass
	// SizeKnown is false when stat failed; the file is still attempted so a
	// read failure is accounted for.
	SizeKnown bool
}

// AllocationState classifies how much of a candidate the plan funds.
type AllocationState int

const (
	AllocFull AllocationState = iota
	AllocSampled
	AllocPartial
	AllocUnindexed
)

// FilePlan is one candidate's budget allocation.
type FilePlan struct {
	Candidate IndexCandidate
	Cap       int64
	Alloc     int64
	State     AllocationState
}

// IndexPlan is the pure output of the two-round allocation.
type IndexPlan struct {
	Files       []FilePlan
	DataQuota   int64
	SourceQuota int64
	Budget      int64
	PerFile     int64
}

const (
	// DataReserveBytes is the fixed data-class floor reserve (16 MiB). It is
	// deliberately a constant: Loop 1 ships zero new YAML knobs. It is capped
	// at half of the total budget so source always keeps at least half.
	DataReserveBytes int64 = 16 << 20
	// FileFloorBytes is the per-file first-round guarantee (16 KiB).
	FileFloorBytes int64 = 16 << 10
)

// indexFormatVersion bumps whenever the fingerprint format/hash semantics or
// classification rules change. It participates in the cache key.
const indexFormatVersion = "wp4-index-v1"

var (
	sourceClassExts = map[string]bool{
		".go": true, ".rs": true, ".py": true, ".mjs": true, ".cjs": true, ".js": true, ".jsx": true,
		".ts": true, ".tsx": true, ".md": true, ".sh": true, ".bash": true, ".tla": true, ".java": true,
		".kt": true, ".kts": true, ".swift": true, ".c": true, ".h": true, ".cc": true, ".cpp": true,
		".hpp": true, ".cs": true, ".rb": true, ".php": true, ".scala": true, ".lua": true, ".vue": true,
		".svelte": true, ".sql": true, ".proto": true, ".thrift": true, ".m": true, ".mm": true, ".dart": true,
	}
	sourceClassNames = map[string]bool{"makefile": true, "dockerfile": true, "jenkinsfile": true}

	secretClassExts = map[string]bool{
		".pem": true, ".key": true, ".p12": true, ".pfx": true,
	}
	configClassExts = map[string]bool{
		".yaml": true, ".yml": true, ".toml": true, ".ini": true, ".cfg": true,
		".conf": true, ".xml": true,
	}
	traceClassExts = map[string]bool{
		".json": true, ".jsonl": true, ".ndjson": true, ".csv": true, ".tsv": true,
		".txt": true, ".log": true, ".env": true,
	}
	// secretClassNames are exact or prefix file names that routinely hold
	// credentials even without a recognizable extension.
	secretClassNames = map[string]bool{
		".npmrc": true, ".netrc": true, ".yarnrc": true, ".pnpmrc": true,
		"credentials": true, "credential": true,
		"id_rsa": true, "id_dsa": true, "id_ecdsa": true, "id_ed25519": true,
	}
)

// ClassifyIndexFile reports whether name is an index candidate and its risk
// class. The rules are the single source of truth shared by discovery, the
// budget planner and the cache config hash.
func ClassifyIndexFile(name string) (IndexClass, bool) {
	lower := strings.ToLower(name)
	if strings.HasPrefix(lower, ".env") {
		// .env, .env.local, .env.production, .env.example ...
		return ClassDataSecret, true
	}
	if secretClassNames[lower] {
		return ClassDataSecret, true
	}
	ext := strings.ToLower(filepath.Ext(name))
	switch {
	case sourceClassExts[ext] || sourceClassNames[lower]:
		return ClassSource, true
	case secretClassExts[ext]:
		return ClassDataSecret, true
	case configClassExts[ext]:
		return ClassDataConfig, true
	case traceClassExts[ext]:
		return ClassDataTrace, true
	}
	return "", false
}

// riskRank orders data classes for floor and fill priority (lower first).
// Source has its own quota and is ranked last within its class.
func riskRank(c IndexClass) int {
	switch c {
	case ClassDataSecret:
		return 0
	case ClassDataConfig:
		return 1
	case ClassDataTrace:
		return 2
	default:
		return 3
	}
}

func effectiveBudgets(cfg Config) (perFile, total int64) {
	perFile = cfg.MaxIndexFileBytes
	if perFile <= 0 {
		perFile = DefaultMaxIndexFileBytes
	}
	total = cfg.MaxIndexTotalBytes
	if total <= 0 {
		total = DefaultMaxIndexTotalBytes
	}
	return perFile, total
}

// PlanIndexAllocation computes the deterministic two-round allocation for
// candidates under total budget B and per-file cap F. It is pure: no file I/O.
//
// Round 1 gives every file up to 16 KiB (risk order when the floor cannot fit
// everyone). Round 2 fills caps high-risk/small-first. Unused quota is
// transferred across classes exactly once.
func PlanIndexAllocation(cands []IndexCandidate, budget, perFile int64) *IndexPlan {
	if perFile <= 0 {
		perFile = DefaultMaxIndexFileBytes
	}
	if budget <= 0 {
		budget = DefaultMaxIndexTotalBytes
	}
	plan := &IndexPlan{Budget: budget, PerFile: perFile, Files: make([]FilePlan, 0, len(cands))}
	for _, c := range cands {
		cap := perFile
		if c.SizeKnown && c.Size >= 0 {
			cap = min(c.Size, perFile)
		}
		if cap < 0 {
			cap = 0
		}
		plan.Files = append(plan.Files, FilePlan{Candidate: c, Cap: cap})
	}

	var dataNeed, sourceNeed int64
	for i := range plan.Files {
		f := &plan.Files[i]
		if f.Candidate.Class == ClassSource {
			sourceNeed += f.Cap
		} else {
			dataNeed += f.Cap
		}
	}

	if dataNeed+sourceNeed <= budget {
		plan.DataQuota = dataNeed
		plan.SourceQuota = sourceNeed
	} else {
		// Fixed 16 MiB data reserve, never more than half the total budget.
		dq := min(DataReserveBytes, budget/2)
		dq = min(dq, dataNeed)
		plan.DataQuota = dq
		plan.SourceQuota = budget - dq
	}

	dataIdx, sourceIdx := classIndexes(plan.Files)
	leftData := allocateClass(plan.Files, dataIdx, plan.DataQuota, true)
	leftSource := allocateClass(plan.Files, sourceIdx, plan.SourceQuota, false)

	// Work-conserving cross-class transfer, exactly once.
	if leftData > 0 {
		leftData = topUpClass(plan.Files, sourceIdx, leftData)
	}
	if leftSource > 0 {
		topUpClass(plan.Files, dataIdx, leftSource)
	}

	for i := range plan.Files {
		f := &plan.Files[i]
		switch {
		case f.Alloc <= 0:
			f.State = AllocUnindexed
		case f.Alloc < f.Cap:
			f.State = AllocPartial
		case f.Candidate.SizeKnown && f.Candidate.Size > perFile && f.Alloc >= perFile:
			f.State = AllocSampled
		default:
			f.State = AllocFull
		}
	}
	return plan
}

func classIndexes(files []FilePlan) (data, source []int) {
	for i := range files {
		if files[i].Candidate.Class == ClassSource {
			source = append(source, i)
		} else {
			data = append(data, i)
		}
	}
	return data, source
}

// allocateClass runs the 16 KiB floor round (risk order) then the cap-fill
// round (risk, then ascending size). It returns unused quota.
func allocateClass(files []FilePlan, idx []int, quota int64, data bool) int64 {
	if len(idx) == 0 {
		return quota
	}
	// Round 1: floors in risk order so secrets/config survive a tiny budget.
	floorOrder := append([]int(nil), idx...)
	sort.SliceStable(floorOrder, func(a, b int) bool {
		ia, ib := floorOrder[a], floorOrder[b]
		if ra, rb := riskRank(files[ia].Candidate.Class), riskRank(files[ib].Candidate.Class); ra != rb {
			return ra < rb
		}
		return files[ia].Candidate.Path < files[ib].Candidate.Path
	})
	remaining := quota
	for _, i := range floorOrder {
		f := &files[i]
		give := min(f.Cap, FileFloorBytes)
		if give > remaining {
			give = remaining
		}
		f.Alloc = give
		remaining -= give
	}
	// Round 2: high-risk first, then smaller files first, stable path tiebreak.
	fillOrder := append([]int(nil), idx...)
	sort.SliceStable(fillOrder, func(a, b int) bool {
		ia, ib := fillOrder[a], fillOrder[b]
		if ra, rb := riskRank(files[ia].Candidate.Class), riskRank(files[ib].Candidate.Class); ra != rb {
			return ra < rb
		}
		sa, sb := files[ia].Candidate.Size, files[ib].Candidate.Size
		if sa != sb {
			return sa < sb
		}
		return files[ia].Candidate.Path < files[ib].Candidate.Path
	})
	for _, i := range fillOrder {
		f := &files[i]
		if remaining <= 0 {
			break
		}
		extra := min(f.Cap-f.Alloc, remaining)
		f.Alloc += extra
		remaining -= extra
	}
	return remaining
}

// topUpClass spends leftover quota on still-underfunded files in fill order.
func topUpClass(files []FilePlan, idx []int, amount int64) int64 {
	order := append([]int(nil), idx...)
	sort.SliceStable(order, func(a, b int) bool {
		ia, ib := order[a], order[b]
		if ra, rb := riskRank(files[ia].Candidate.Class), riskRank(files[ib].Candidate.Class); ra != rb {
			return ra < rb
		}
		sa, sb := files[ia].Candidate.Size, files[ib].Candidate.Size
		if sa != sb {
			return sa < sb
		}
		return files[ia].Candidate.Path < files[ib].Candidate.Path
	})
	for _, i := range order {
		if amount <= 0 {
			break
		}
		f := &files[i]
		give := min(f.Cap-f.Alloc, amount)
		if give <= 0 {
			continue
		}
		f.Alloc += give
		amount -= give
	}
	return amount
}

// RepoIndex is the immutable, shareable fingerprint baseline of one clean
// repository tree. It contains only repository-derived read-only structures;
// request-private rules (hosts, IDs, custom patterns), document paragraphs and
// extra contents never enter it. All hash sets are frozen with exact-cap backing
// arrays; substring maps are treated as read-only after BuildRepoIndex returns.
type RepoIndex struct {
	codeNgrams        hashSet
	dataNgrams        hashSet
	docNgrams         hashSet
	sourceProseNgrams hashSet
	codeAnchorNgrams  hashSet
	sourceSubstrings  substringIndex
	dataSubstrings    substringIndex
	knownRelPaths     relPathIndex
	stats             IndexStats
}

// Stats returns the content-free coverage statistics of the shared index.
func (ri *RepoIndex) Stats() IndexStats { return ri.stats }

// ConfigFingerprint hashes every index-affecting rule so caches never share
// snapshots across windows, budgets or classification versions.
func ConfigFingerprint(cfg Config) string {
	perFile, total := effectiveBudgets(cfg)
	h := sha256.New()
	fmt.Fprintf(h, "fmt=%s unicode=%s cw=%d dw=%d spw=%d f=%d b=%d reserve=%d floor=%d\n",
		indexFormatVersion, unicode.Version, effectiveCodeWindow(cfg), effectiveDocWindow(cfg),
		SourceProseTokenWindow, perFile, total, DataReserveBytes, FileFloorBytes)
	writeClassRuleFingerprint(h)
	return hex.EncodeToString(h.Sum(nil))[:16]
}

func effectiveCodeWindow(cfg Config) int {
	if cfg.CodeTokenWindow > 0 {
		return cfg.CodeTokenWindow
	}
	return DefaultCodeTokenWindow
}

func effectiveDocWindow(cfg Config) int {
	if cfg.DocTokenWindow > 0 {
		return cfg.DocTokenWindow
	}
	return DefaultDocTokenWindow
}

func writeClassRuleFingerprint(h interface{ Write([]byte) (int, error) }) {
	dump := func(label string, m map[string]bool) {
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		fmt.Fprintf(h, "%s=", label)
		for _, k := range keys {
			fmt.Fprintf(h, "%s,", k)
		}
		h.Write([]byte("\n"))
	}
	dump("source_ext", sourceClassExts)
	dump("source_name", sourceClassNames)
	dump("secret_ext", secretClassExts)
	dump("secret_name", secretClassNames)
	dump("config_ext", configClassExts)
	dump("trace_ext", traceClassExts)
}
