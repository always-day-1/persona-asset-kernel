package redaction

import (
	"encoding/base64"
	"fmt"
	"strings"
	"testing"
)

// wp2ShardPad is space-separated benign prose (~736 bytes) so each of the
// 10k shards is a realistic ~850-byte structured fragment rather than one
// long encoded run.
var wp2ShardPad = strings.Repeat(
	"the bounded window aggregates direct calls across cases traces and budget thresholds ", 9)

// buildAdversarialJSON builds a synthetic adversarial JSON tree with shard
// count short fragments, an optional slash-dense tail and multi-layer encoded
// canaries. All material is fake (CANARY_SECRET_X991).
func buildAdversarialJSON(shards, tailRepeats int, pad string) []byte {
	var sb strings.Builder
	sb.Grow(shards*(200+len(pad)) + tailRepeats*19)
	sb.WriteString(`{"status":"OK","findings":[`)
	for i := 0; i < shards; i++ {
		if i > 0 {
			sb.WriteByte(',')
		}
		fmt.Fprintf(&sb, `{"i":%d,"claim":"shard_%05d direct_rate score_direct_calls case trace window budget %s"}`,
			i, i, pad)
	}
	canaryB64 := base64.StdEncoding.EncodeToString([]byte(wp2Canary))
	outer := base64.StdEncoding.EncodeToString([]byte(canaryB64))
	sb.WriteString(`],"blobs":["` + canaryB64 + `","` + outer + `"],"tail":"`)
	sb.WriteString(strings.Repeat("path/fragment/token/", tailRepeats))
	sb.WriteString(`"}`)
	return []byte(sb.String())
}

// BenchmarkWP2AdversarialJSON8MiB is the required ~8 MiB adversarial case:
// 10k short shards (~800 B each) + multi-layer base64 canaries + a bounded
// slash-dense tail. It exercises per-leaf canonicalization across 10k fields
// and proves there is no pairwise field permutation.
//
//	go test ./internal/redaction -run='^$' -bench=BenchmarkWP2AdversarialJSON8MiB -benchmem -benchtime=1x
func BenchmarkWP2AdversarialJSON8MiB(b *testing.B) {
	raw := buildAdversarialJSON(10000, 4000, wp2ShardPad)
	b.ReportMetric(float64(len(raw))/1024/1024, "MiB")
	b.SetBytes(int64(len(raw)))
	g := New(Config{})
	b.ResetTimer()
	for n := 0; n < b.N; n++ {
		v := g.InspectJSON(raw)
		if v.PayloadSHA256 == "" {
			b.Fatal("empty digest")
		}
	}
}

// TestWP2AdversarialBoundedCompletion runs a smaller multi-shard adversarial
// tree through the default suite to prove bounded completion and canary
// recovery without making -race runs multi-minute. The full ~8 MiB shape lives
// in BenchmarkWP2AdversarialJSON8MiB.
func TestWP2AdversarialBoundedCompletion(t *testing.T) {
	raw := buildAdversarialJSON(2000, 2000, wp2ShardPad)
	if len(raw) < 1<<20 {
		t.Fatalf("fixture too small: %d bytes", len(raw))
	}
	g := New(Config{})
	v := g.InspectJSON(raw)
	if v.Passed {
		t.Fatal("adversarial tree should recover a layered canary")
	}
}

// TestWP2DecodeBudgetCaps verifies the per-text 8-blob cap and the per-payload
// 256-blob / 4 MiB totals and reports the bounded decode volume.
func TestWP2DecodeBudgetCaps(t *testing.T) {
	blob := base64.StdEncoding.EncodeToString([]byte(strings.Repeat("a", 64)))

	cb := &canonBudget{}
	var many strings.Builder
	for i := 0; i < 400; i++ {
		many.WriteString(blob)
		many.WriteByte(' ')
	}
	decoded := canonicalDecodeBlobs(many.String(), cb)
	if len(decoded) > canonMaxBlobsPerText {
		t.Fatalf("per-text blob cap violated: %d", len(decoded))
	}

	shared := &canonBudget{}
	totalDecoded := 0
	for i := 0; i < 400; i++ {
		got := canonicalDecodeBlobs(blob, shared)
		for _, d := range got {
			totalDecoded += len(d)
		}
	}
	if shared.blobs > canonMaxPayloadBlobs {
		t.Fatalf("payload blob cap violated: %d", shared.blobs)
	}
	if shared.decodedBytes > canonMaxPayloadDecodeBytes {
		t.Fatalf("payload decode byte cap violated: %d", shared.decodedBytes)
	}
	if !shared.exceeded {
		t.Fatal("expected budget exceeded signal after exhausting caps")
	}
	t.Logf("bounded decode: blobs=%d decoded_bytes=%d cap_blobs=%d cap_bytes=%d total_decoded=%d",
		shared.blobs, shared.decodedBytes, canonMaxPayloadBlobs, canonMaxPayloadDecodeBytes, totalDecoded)
}
