package dockernel

import (
	"strconv"
	"testing"
)

func TestCapOutlineKeepsHighLevelHeadingsAndOrder(t *testing.T) {
	nodes := []SkeletonNode{
		{SectionID: "h1a", Level: 1, Heading: "A"},
		{SectionID: "h2a", Level: 2, Heading: "A.1"},
	}
	for i := 0; i < 203; i++ {
		nodes = append(nodes, SkeletonNode{SectionID: "d" + strconv.Itoa(i), Level: 3, Heading: "D" + strconv.Itoa(i)})
	}
	kept, total, truncated := CapOutline(nodes, MaxAssetOutlineSections)
	if total != 205 || !truncated {
		t.Fatalf("total=%d truncated=%v", total, truncated)
	}
	if len(kept) != MaxAssetOutlineSections {
		t.Fatalf("kept=%d want %d", len(kept), MaxAssetOutlineSections)
	}
	if kept[0].SectionID != "h1a" || kept[1].SectionID != "h2a" {
		t.Fatalf("high-level headings must lead in original order: %+v %+v", kept[0], kept[1])
	}
	// High-level nodes already occupy the first two positions, so the cap is
	// the first 200 nodes in document order.
	for i := range kept {
		if kept[i].SectionID != nodes[i].SectionID {
			t.Fatalf("kept order mismatch at %d: %s != %s", i, kept[i].SectionID, nodes[i].SectionID)
		}
	}
}

func TestCapOutlineSmallOutlineUntouched(t *testing.T) {
	nodes := []SkeletonNode{{SectionID: "a", Level: 1}, {SectionID: "b", Level: 3}}
	kept, total, truncated := CapOutline(nodes, 200)
	if total != 2 || truncated || len(kept) != 2 {
		t.Fatalf("small outline changed: total=%d trunc=%v kept=%d", total, truncated, len(kept))
	}
}

func TestCapOutlinePreservesDeepHighLevelWhenFrontLoaded(t *testing.T) {
	// 210 level-2 headings: all are high-level but the cap still applies and
	// the result is a contiguous prefix.
	nodes := make([]SkeletonNode, 0, 210)
	for i := 0; i < 210; i++ {
		nodes = append(nodes, SkeletonNode{SectionID: "h" + strconv.Itoa(i), Level: 2})
	}
	kept, total, truncated := CapOutline(nodes, 200)
	if total != 210 || !truncated || len(kept) != 200 {
		t.Fatalf("got total=%d trunc=%v kept=%d", total, truncated, len(kept))
	}
	if kept[199].SectionID != "h199" {
		t.Fatalf("expected contiguous prefix ending h199, got %s", kept[199].SectionID)
	}
}
