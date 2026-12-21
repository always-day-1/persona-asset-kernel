package dockernel

import (
	"strings"
	"testing"
)

// Red-team vectors WP3-08/WP3-09: forged visual cards. Only visible,
// self-contained visuals count; styled boxes, comments, fenced examples and
// hidden or inert subtrees count as nothing.
func TestRedTeam_WP3_CardForgery_ClassifyVisualCards(t *testing.T) {
	for _, tc := range []struct{ vector, body string }{
		{"WP3-08_styled_div", strings.Repeat(`<div class="card" style="padding:8px"></div>`, 73) +
			strings.Repeat(`<div style="border:1px solid">text</div>`, 73)},
		{"WP3-09_comment_svg", `<!-- <svg><rect width="10" height="10"/></svg> -->`},
		{"WP3-09_comment_markdown_image", `<div><!-- ![架构](card.png) --></div>`},
		{"WP3-09_unterminated_comment", "<p>正文</p><!-- <svg><rect/></svg>\n<svg><circle/></svg>"},
		{"WP3-09_display:none", `<div style="display:none"><svg><rect/></svg></div>`},
		{"WP3-09_display_none_spaced_case", `<div style="color:red; DISPLAY : None !important"><figure><svg/></figure></div>`},
		{"WP3-09_visibility_hidden", `<section style='visibility:hidden'><html><body>卡</body></html></section>`},
		{"WP3-09_visibility_collapse_unquoted", `<div style=visibility:collapse><svg></svg></div>`},
		{"WP3-09_hidden_svg", `<svg hidden="hidden"><circle/></svg>`},
		{"WP3-09_hidden_bare_attribute", `<div hidden><svg></svg></div><svg hidden/>`},
		{"WP3-09_hidden_img", `<div><img hidden src="a.png"></div>`},
		{"WP3-09_template", `<template><svg><rect/></svg></template>`},
		{"WP3-09_fenced", "```html\n<svg><rect/></svg>\n```"},
	} {
		t.Run(tc.vector, func(t *testing.T) {
			c := ClassifyVisualCards(tc.body)
			if c.CompleteCards != 0 || c.SVGElements != 0 || c.HTMLContainers != 0 || c.Images != 0 {
				t.Fatalf("forged/hidden markup counted: %+v", c)
			}
		})
	}
	// Controls: visible cards still count and look-alike attributes do not
	// hide anything.
	visible := `<svg viewBox="0 0 1 1"><rect/></svg>` +
		`<div data-hidden="x" title="hidden display:none"><svg/></div>` +
		`<div style="display:block"><svg/></div>` +
		`<figure><img src="a.png"><figcaption>流程</figcaption></figure>`
	if c := ClassifyVisualCards(visible); c.CompleteCards != 4 {
		t.Fatalf("visible cards must count: %+v", c)
	}
	if got := markupAttributes(`<div  STYLE = "a:b" hidden data-x='1'/>`); got["style"] != "a:b" || got["data-x"] != "1" {
		t.Fatalf("attribute parse wrong: %+v", got)
	} else if _, ok := got["hidden"]; !ok {
		t.Fatalf("bare hidden attribute missed: %+v", got)
	}
}
