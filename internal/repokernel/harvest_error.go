package repokernel

import (
	"errors"
	"path"
	"path/filepath"
	"strings"
)

// HarvestError adds diagnosis context to an internal repository harvest or
// path-CAS failure. Error() deliberately contains only a stable stage, a
// validated repository-relative path and a machine cause code: the wrapped
// cause stays available through Unwrap for errors.Is checks but is never
// rendered wholesale, because low-level os/git errors can carry host paths.
type HarvestError struct {
	Stage string
	Path  string
	Cause string
	cause error
}

func (e *HarvestError) Error() string {
	if e == nil {
		return "REPO_HARVEST_ERROR"
	}
	var b strings.Builder
	b.WriteString("REPO_HARVEST_ERROR")
	if e.Stage != "" {
		b.WriteString(": stage=")
		b.WriteString(e.Stage)
	}
	if e.Path != "" {
		b.WriteString(" path=")
		b.WriteString(e.Path)
	}
	if e.Cause != "" {
		b.WriteString(" cause=")
		b.WriteString(e.Cause)
	}
	return b.String()
}

func (e *HarvestError) Unwrap() error { return e.cause }

// ErrorCode keeps the L1-visible terminal code compatible with the historical
// stable cause (for example PATH_TRAVERSAL_DENIED), not the wrapper label.
func (e *HarvestError) ErrorCode() string {
	if e == nil || e.Cause == "" {
		return "REPO_HARVEST_ERROR"
	}
	return e.Cause
}

// FindHarvestError returns the outermost typed harvest error in the chain.
func FindHarvestError(err error) *HarvestError {
	var typed *HarvestError
	if errors.As(err, &typed) {
		return typed
	}
	return nil
}

// IsRefundableHarvestError reports whether err is an internal path/CAS failure
// for which the MCP layer may refund one code-call slot. Security policy,
// outbound redaction, budget, cancellation and uncertain-repository errors are
// intentionally excluded.
func IsRefundableHarvestError(err error) bool {
	typed := FindHarvestError(err)
	if typed == nil {
		return false
	}
	switch typed.Cause {
	case "PATH_TRAVERSAL_DENIED", "REPO_BASE_CHANGED", "REPO_HEAD_CHANGED", "REPO_BRANCH_SWITCHED":
		return true
	default:
		return false
	}
}

// WrapHarvestError annotates a recognized internal failure. Unrecognized
// errors (including MODE_DENIED, context cancellation/deadline and outbound
// gate errors) are returned unchanged so callers cannot accidentally classify
// them as refundable internal failures.
func WrapHarvestError(stage, rel string, err error) error {
	if err == nil {
		return nil
	}
	cause := harvestCauseCode(err)
	if cause == "" {
		return err
	}
	relPath := safeHarvestRelPath(rel)
	var previous *HarvestError
	if errors.As(err, &previous) {
		if relPath == "" {
			relPath = previous.Path
		}
		stage = mergeHarvestStages(stage, previous.Stage)
	}
	return &HarvestError{
		Stage: safeHarvestStage(stage),
		Path:  relPath,
		Cause: cause,
		cause: err,
	}
}

func harvestCauseCode(err error) string {
	if err == nil {
		return ""
	}
	var typed *HarvestError
	if errors.As(err, &typed) && typed.Cause != "" {
		return typed.Cause
	}
	switch {
	case errors.Is(err, errScope):
		return "PATH_TRAVERSAL_DENIED"
	case errors.Is(err, errBaseChanged):
		return "REPO_BASE_CHANGED"
	case errors.Is(err, errHeadChanged):
		return "REPO_HEAD_CHANGED"
	case errors.Is(err, errBranchSwitched):
		return "REPO_BRANCH_SWITCHED"
	}
	head, _, _ := strings.Cut(strings.TrimSpace(err.Error()), ":")
	switch strings.TrimSpace(head) {
	case "PATH_TRAVERSAL_DENIED", "REPO_BASE_CHANGED", "REPO_HEAD_CHANGED", "REPO_BRANCH_SWITCHED":
		return strings.TrimSpace(head)
	default:
		return ""
	}
}

func mergeHarvestStages(outer, inner string) string {
	outer = safeHarvestStage(outer)
	inner = safeHarvestStage(inner)
	switch {
	case outer == "harvest":
		return inner
	case inner == "harvest" || outer == inner:
		return outer
	case len(outer)+1+len(inner) <= 96:
		return outer + "." + inner
	default:
		return outer
	}
}

func safeHarvestStage(stage string) string {
	stage = strings.ToLower(strings.TrimSpace(stage))
	if stage == "" || len(stage) > 96 {
		return "harvest"
	}
	for _, r := range stage {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '_' || r == '-' || r == '.' {
			continue
		}
		return "harvest"
	}
	return stage
}

// safeHarvestRelPath accepts only a clean, non-absolute path that cannot carry
// a host root, traversal segment, URL, control byte or source excerpt.
func safeHarvestRelPath(rel string) string {
	rel = strings.TrimSpace(rel)
	if rel == "" || len(rel) > 240 || strings.ContainsAny(rel, "\\\x00\r\n\t") || strings.Contains(rel, ":") {
		return ""
	}
	if strings.HasPrefix(rel, "/") || filepath.IsAbs(rel) || path.IsAbs(filepath.ToSlash(rel)) {
		return ""
	}
	clean := path.Clean(filepath.ToSlash(rel))
	clean = strings.TrimPrefix(clean, "./")
	if clean == "" || clean == "." || clean == ".." || strings.HasPrefix(clean, "../") {
		return ""
	}
	for _, part := range strings.Split(clean, "/") {
		if part == "" || part == ".." {
			return ""
		}
	}
	return clean
}
