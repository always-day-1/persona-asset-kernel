package mcp

import (
	"context"
	"strconv"
	"testing"
	"time"

	"github.com/always-day-1/persona-asset-kernel/internal/dockernel"
)

func TestWP6DocListSemaphoreQueueCountsAgainstTimeout(t *testing.T) {
	const docCount = 18
	ids := make([]string, docCount)
	for i := range ids {
		ids[i] = "d" + strconv.Itoa(i+1)
	}
	prov := newWP6CountingDocProvider()
	prov.slowDelay = time.Second // all provider calls wait for their ctx deadline
	cfg := wp6DocConfig(t, ids)
	srv := NewServer(cfg, dockernel.New(cfg, prov, nil), nil, &stubSidecarWorker{})
	const timeout = 80 * time.Millisecond
	srv.docListTimeout = timeout

	jobs := make([]docListJob, 0, len(ids))
	for _, id := range ids {
		jobs = append(jobs, docListJob{docID: id, entry: map[string]any{"asset_ref": wp6Handle(id)}})
	}
	start := time.Now()
	srv.enrichDocListAssets(context.Background(), jobs)
	elapsed := time.Since(start)

	// 18 slow docs at concurrency 3 form six batches. Without queue time in the
	// budget this takes about 6*timeout; one shared per-doc deadline should
	// finish in roughly one batch. Generous margin absorbs scheduler noise.
	if elapsed > 3*timeout {
		t.Fatalf("%d slow docs took %s; queue wait is still outside the per-doc budget", docCount, elapsed)
	}
	for _, job := range jobs {
		if job.entry["section_count"] != 0 || job.entry["sections_truncated"] != false {
			t.Fatalf("timed-out projection not marked unavailable: %+v", job.entry)
		}
	}
}
