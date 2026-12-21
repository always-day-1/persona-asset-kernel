package dockernel

import (
	"encoding/json"
	"strings"
	"testing"
)

// ---- G3.3: figure/svg card counts isomorphic to the objective check ----

func TestW6_AuthoritativeCaliber_FigureCardsIsomorphic(t *testing.T) {
	const svg = `<svg viewBox="0 0 600 200"><text x="10" y="20">流程</text></svg>`
	cases := []struct {
		name           string
		body           string
		figure, svgOut int
	}{
		// <figure> without the card class/data-card + <svg>: never a figure card.
		{"plain_figure_svg_x2", "# 结论\n\n<figure>" + svg + "</figure>\n<figure>" + svg + "</figure>", 0, 2},
		{"figure_with_figcaption_only", "<figure>" + svg + "<figcaption>说明</figcaption></figure>", 0, 1},
		{"visual_card_figure", `<figure class="visual-card" data-card="flow">` + svg + `</figure>`, 1, 0},
		{"visual_card_type", `<figure class="a visual-card" data-card-type="timeline">` + svg + `</figure>`, 1, 0},
		{"empty_data_card", `<figure class="visual-card" data-card="">` + svg + `</figure>`, 0, 1},
		{"class_without_data_card", `<figure class="visual-card">` + svg + `</figure>`, 0, 1},
		{"mixed", `<figure class="visual-card" data-card="a">` + svg + "</figure>\n" + svg + "\n<figure>" + svg + "</figure>", 1, 2},
		{"unclosed_svg", "<svg viewBox=\"0 0 1 1\"><text>x</text>", 0, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := DocCraftMetricsFor([]string{"s1"}, map[string]string{"s1": tc.body})
			if m.VisualFigureCards != tc.figure || m.StandaloneSVGCards != tc.svgOut {
				t.Fatalf("visual_figure_cards=%d standalone_svg_cards=%d want %d/%d", m.VisualFigureCards, m.StandaloneSVGCards, tc.figure, tc.svgOut)
			}
			raw, _ := json.Marshal(m)
			for _, leak := range []string{"流程", "说明", "flow", "timeline", "<svg", "figure>"} {
				if strings.Contains(string(raw), leak) {
					t.Fatalf("metrics leaked %q: %s", leak, raw)
				}
			}
		})
	}
}
