package dockernel

import (
	"encoding/json"
	"strings"
	"testing"
)

func w5Metrics(body string) DocCraftMetrics {
	return DocCraftMetricsFor([]string{"s"}, map[string]string{"s": body})
}

func w5AssertLabels(t *testing.T, m DocCraftMetrics) {
	t.Helper()
	if m.Scope != "changed_sections" || m.TableMetricSyntax != "markdown_pipe_and_html_table" || m.CardCountScope != "outermost_atomic" {
		t.Fatalf("caliber labels drift: %+v", m)
	}
}

// A plain-text export lays a table out as one field per line with blank-line
// groups: no pipe and no table markup, so the table counts are 0 and the
// labels say exactly which syntax was looked for.
func TestW5_DocCraftMetricsPlainTextFlatFieldsZeroTable(t *testing.T) {
	var lines []string
	for row := 0; row < 4; row++ {
		lines = append(lines, "字段甲", "字段乙", "字段丙", "字段丁", "字段戊", "")
	}
	m := w5Metrics("结论：保持现状。\n" + strings.Join(lines, "\n"))
	w5AssertLabels(t, m)
	if m.MaxTableRows != 0 || m.MaxTableCols != 0 {
		t.Fatalf("flat plain-text fields must not count as a table: %+v", m)
	}
}

func TestW5_DocCraftMetricsHTMLTableShape(t *testing.T) {
	cases := []struct {
		name       string
		body       string
		rows, cols int
	}{
		{"header_plus_three_rows", "<table><tr><th>a</th><th>b</th><th>c</th><th>d</th></tr>" +
			"<tr><td>1</td><td>2</td><td>3</td><td>4</td></tr><tr><td>5</td><td>6</td><td>7</td><td>8</td></tr>" +
			"<tr><td>9</td><td>10</td><td>11</td><td>12</td></tr></table>", 3, 4},
		{"thead_tbody_and_colspan", "<table><thead><tr><th colspan=\"2\">ab</th><th>c</th></tr></thead>" +
			"<tbody><tr><td>1</td><td colspan=3>2</td></tr></tbody></table>", 1, 4},
		{"unclosed_rows_and_cells", "<table><tr><th>a<th>b<tr><td>1<td>2<tr><td>3<td>4</table>", 2, 2},
		{"nested_table_counts_alone", "<table><tr><td>outer<table><tr><td>i</td><td>j</td><td>k</td></tr></table></td></tr></table>", 1, 3},
		{"fenced_table_ignored", "```html\n<table><tr><td>1</td><td>2</td></tr></table>\n```", 0, 0},
		{"hidden_table_ignored", "<table hidden><tr><td>1</td><td>2</td></tr></table>", 0, 0},
		{"commented_table_ignored", "<!-- <table><tr><td>1</td></tr></table> -->", 0, 0},
		{"larger_markdown_table_wins", "| a | b | c | d | e |\n|---|---|---|---|---|\n| 1 | 2 | 3 | 4 | 5 |\n" +
			"<table><tr><td>1</td><td>2</td></tr><tr><td>3</td><td>4</td></tr></table>", 2, 5},
	}
	for _, tc := range cases {
		m := w5Metrics(tc.body)
		w5AssertLabels(t, m)
		if m.MaxTableRows != tc.rows || m.MaxTableCols != tc.cols {
			t.Errorf("%s: rows=%d cols=%d, want %d/%d", tc.name, m.MaxTableRows, m.MaxTableCols, tc.rows, tc.cols)
		}
	}
	// The doc lint table check is unchanged: it still measures Markdown pipes.
	if sl := sectionSlots("<table><tr><td>1</td><td>2</td></tr></table>"); sl.MaxTableCols != 0 || sl.MaxTableRows != 0 {
		t.Fatalf("lint slots must keep their Markdown-only caliber: %+v", sl)
	}
}

// An html card holding a figure holding an svg is one outermost atomic unit:
// its inner figure and svg are not counted again, and the label says so.
func TestW5_DocCraftMetricsNestedCardOutermostAtomic(t *testing.T) {
	m := w5Metrics(`<html><body><figure><svg viewBox="0 0 1 1"><rect/></svg><figcaption>c</figcaption></figure></body></html>`)
	w5AssertLabels(t, m)
	if m.HTMLContainers != 1 || m.SVGElements != 0 || m.FigureElements != 0 {
		t.Fatalf("nested card must count once at the outermost atomic container: %+v", m)
	}
	two := w5Metrics(`<figure><svg viewBox="0 0 1 1"></svg></figure>` + "\n" + `<html><body><svg viewBox="0 0 1 1"></svg></body></html>`)
	if two.HTMLContainers != 1 || two.FigureElements != 1 || two.SVGElements != 1 {
		t.Fatalf("sibling cards: %+v", two)
	}
}

func TestW5_DocCraftMetricsZeroContentWithTables(t *testing.T) {
	secret := "## 机密路线图\n| 负责人 | 内部代号 |\n|---|---|\n| 张三 | 天穹计划 |\n" +
		"<table><tr><th>项目</th></tr><tr><td>草稿正文 internal/plan.md</td></tr></table>\n" +
		"<html><figure><svg><text>隐藏卡片文字</text></svg></figure></html>\n"
	encoded, err := json.Marshal(DocCraftMetricsFor([]string{"sec_secret"}, map[string]string{"sec_secret": secret}))
	if err != nil {
		t.Fatal(err)
	}
	for _, leak := range []string{"机密", "负责人", "张三", "天穹", "项目", "草稿", "internal/plan.md", "隐藏", "sec_secret", "<", "|"} {
		if strings.Contains(string(encoded), leak) {
			t.Fatalf("craft metrics leaked %q: %s", leak, encoded)
		}
	}
	var m DocCraftMetrics
	if err := json.Unmarshal(encoded, &m); err != nil {
		t.Fatal(err)
	}
	w5AssertLabels(t, m)
	if m.MaxTableRows != 1 || m.MaxTableCols != 2 || m.HTMLContainers != 1 {
		t.Fatalf("metrics: %+v", m)
	}
}
