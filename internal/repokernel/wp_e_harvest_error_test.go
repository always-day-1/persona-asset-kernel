package repokernel

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWPEHarvestPathErrorContextIsSafeAndWrapped(t *testing.T) {
	root := t.TempDir()
	outside := t.TempDir()
	if err := os.Symlink(outside, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}

	_, err := safeJoin(root, "link/file.go")
	if err == nil {
		t.Fatal("symlink parent must remain denied")
	}
	typed := FindHarvestError(err)
	if typed == nil {
		t.Fatalf("expected typed harvest error, got %T %v", err, err)
	}
	if typed.Cause != "PATH_TRAVERSAL_DENIED" || typed.Path != "link/file.go" {
		t.Fatalf("unexpected harvest context: %+v", typed)
	}
	if !strings.Contains(typed.Error(), "stage=safe_join") || !strings.Contains(typed.Error(), "path=link/file.go") {
		t.Fatalf("error text lacks stage/path: %s", typed.Error())
	}
	if strings.Contains(typed.Error(), root) || strings.Contains(typed.Error(), outside) {
		t.Fatalf("error leaked host path: %s", typed.Error())
	}
	if !errors.Is(err, errScope) {
		t.Fatalf("wrapped cause must remain discoverable via errors.Is: %v", err)
	}
	if !IsRefundableHarvestError(err) {
		t.Fatal("path denial should be eligible for one bounded code refund")
	}

	_, traversalErr := safeJoin(root, "../../etc/passwd")
	traversal := FindHarvestError(traversalErr)
	if traversal == nil {
		t.Fatalf("expected typed traversal error, got %v", traversalErr)
	}
	if traversal.Path != "" || strings.Contains(traversal.Error(), "../../") || strings.Contains(traversal.Error(), root) {
		t.Fatalf("invalid traversal value must not be echoed: %+v (%s)", traversal, traversal.Error())
	}
}

func TestWPEPathCASErrorCarriesRelativePathAndCause(t *testing.T) {
	dir := initTempGitGoRepo(t, "")
	k := New(repoTestConfig(dir), nil)
	ctx := context.Background()

	planA, cleanA := wp04PlanCopy(t, k, dir, map[string]string{
		"calc/calc.go": "package calc\n\nfunc Add(a, b int) int { return a + b }\n",
	})
	defer cleanA()
	planB, cleanB := wp04PlanCopy(t, k, dir, map[string]string{
		"calc/calc.go": "package calc\n\nfunc Add(a, b int) int { return a*b }\n",
	})
	defer cleanB()

	if err := planA.PublishCopyPlan(ctx); err != nil {
		t.Fatalf("publish A: %v", err)
	}
	err := planB.PublishCopyPlan(ctx)
	if !errors.Is(err, errBaseChanged) {
		t.Fatalf("expected wrapped REPO_BASE_CHANGED, got %v", err)
	}
	typed := FindHarvestError(err)
	if typed == nil {
		t.Fatalf("expected typed CAS error, got %T %v", err, err)
	}
	if typed.Cause != "REPO_BASE_CHANGED" || typed.Path != "calc/calc.go" {
		t.Fatalf("unexpected CAS context: %+v", typed)
	}
	if !strings.Contains(typed.Stage, "path_cas_compare") {
		t.Fatalf("missing CAS stage: %+v", typed)
	}
	if strings.Contains(typed.Error(), dir) {
		t.Fatalf("CAS error leaked repository host path: %s", typed.Error())
	}
	if !IsRefundableHarvestError(err) {
		t.Fatal("path-scoped CAS conflict should be eligible for one bounded code refund")
	}
}

func TestWPEWrapHarvestErrorExcludesPolicyAndCancellation(t *testing.T) {
	for _, err := range []error{
		errors.New("MODE_DENIED"),
		errors.New("OUTBOUND_REDACTION_BLOCKED"),
		errors.New("WORKER_CALL_BUDGET_EXCEEDED"),
		context.Canceled,
		context.DeadlineExceeded,
		errUncertain,
	} {
		wrapped := WrapHarvestError("code_publish", "internal/x.go", err)
		if FindHarvestError(wrapped) != nil || IsRefundableHarvestError(wrapped) {
			t.Fatalf("%v must not become a refundable harvest error: %T %v", err, wrapped, wrapped)
		}
	}
}
