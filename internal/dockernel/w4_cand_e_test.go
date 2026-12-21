package dockernel

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
)

func TestW4_DocCraftMetricsPlaceholderAndDepth(t *testing.T) {
	body := strings.Join([]string{
		"结论：上线；下一步：灰度。",
		"## 第一节",
		"#",
		"### ",
		"## ##",
		"#### 深层标题",
		"#hashtag is not a heading",
		"```",
		"# fenced placeholder is ignored",
		"###### fenced depth is ignored",
		"```",
		"<h5>html heading</h5>",
		"| a | b | c |",
		"|---|---|---|",
		"| 1 | 2 | 3 |",
		"| 4 | 5 | 6 |",
		`<img src="https://cdn.example.com/x.png">`,
		"<whiteboard token=\"w\"></whiteboard>",
	}, "\n")
	m := DocCraftMetricsFor([]string{"s1", "missing"}, map[string]string{"s1": body})
	want := DocCraftMetrics{
		Scope: DocCraftScopeChangedSections, TableMetricSyntax: DocCraftTableSyntax, CardCountScope: DocCraftCardScopeOutermostAtomic,
		ChangedSections: 2, MaxHeadingDepth: 5, PlaceholderHeadingCount: 3,
		MaxTableRows: 2, MaxTableCols: 3, LeadSummaryOK: true,
		ExternalLinks: 1, NativeBoards: 1,
	}
	if m != want {
		t.Fatalf("metrics\n got %+v\nwant %+v", m, want)
	}
	labelsOnly := DocCraftMetrics{Scope: DocCraftScopeChangedSections, TableMetricSyntax: DocCraftTableSyntax, CardCountScope: DocCraftCardScopeOutermostAtomic}
	if empty := DocCraftMetricsFor(nil, nil); empty != labelsOnly {
		t.Fatalf("no changed sections must be zero counts with caliber labels: %+v", empty)
	}
}

func TestW4_DocCraftMetricsCarrierSplit(t *testing.T) {
	cases := []struct {
		name              string
		body              string
		svg, html, figure int
	}{
		{"bare_svg", `<svg viewBox="0 0 1 1"><rect/></svg>`, 1, 0, 0},
		{"figure_wraps_svg", `<figure><svg viewBox="0 0 1 1"></svg><figcaption>c</figcaption></figure>`, 1, 0, 1},
		{"html_card", `<html><body><div style="x">card</div></body></html>`, 0, 1, 0},
		{"figure_inside_svg_is_not_a_container", `<svg><figure></figure></svg>`, 1, 0, 0},
		{"nested_figures_count_once", `<figure><figure><svg></svg></figure></figure>`, 1, 0, 1},
		{"fenced_markup_ignored", "```html\n<figure><svg></svg></figure>\n```", 0, 0, 0},
		{"hidden_figure_ignored", `<figure hidden><svg></svg></figure>`, 0, 0, 0},
	}
	for _, tc := range cases {
		m := DocCraftMetricsFor([]string{"s"}, map[string]string{"s": tc.body})
		if m.SVGElements != tc.svg || m.HTMLContainers != tc.html || m.FigureElements != tc.figure {
			t.Errorf("%s: svg=%d html=%d figure=%d, want %d/%d/%d", tc.name, m.SVGElements, m.HTMLContainers, m.FigureElements, tc.svg, tc.html, tc.figure)
		}
		if c := ClassifyVisualCards(tc.body); c.FigureElements != tc.figure {
			t.Errorf("%s: classifier figure_elements=%d", tc.name, c.FigureElements)
		}
	}
}

func TestW4_DocCraftMetricsZeroContent(t *testing.T) {
	secret := "## 机密路线图 internal/plan.md\n#\n<figure><svg><text>草稿正文</text></svg></figure>\n"
	encoded, err := json.Marshal(DocCraftMetricsFor([]string{"sec_secret"}, map[string]string{"sec_secret": secret}))
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"机密", "internal/plan.md", "草稿", "sec_secret", "<"} {
		if strings.Contains(string(encoded), leak) {
			t.Fatalf("craft metrics leaked %q: %s", leak, encoded)
		}
	}
	var fields map[string]any
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatal(err)
	}
	labels := map[string]string{
		"scope": DocCraftScopeChangedSections, "table_metric_syntax": DocCraftTableSyntax, "card_count_scope": DocCraftCardScopeOutermostAtomic,
	}
	keys := make([]string, 0, len(fields))
	for k, v := range fields {
		keys = append(keys, k)
		switch typed := v.(type) {
		case float64, bool:
		case string:
			if labels[k] == "" || typed != labels[k] {
				t.Fatalf("string field %s must be a fixed caliber label, got %q", k, typed)
			}
		default:
			t.Fatalf("field %s is not an integer, boolean or fixed label: %T", k, v)
		}
	}
	slices.Sort(keys)
	want := []string{"card_count_scope", "changed_sections", "complete_cards", "external_links", "figure_elements", "html_containers", "lead_summary_ok",
		"max_heading_depth", "max_table_cols", "max_table_rows", "native_boards", "placeholder_heading_count", "scope", "standalone_svg_cards", "svg_elements",
		"table_metric_syntax", "visual_figure_cards"}
	if !slices.Equal(keys, want) {
		t.Fatalf("closed metric set changed: %v", keys)
	}
}
