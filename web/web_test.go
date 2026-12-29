package web

import (
	"html/template"
	"strings"
	"testing"
)

func TestIndexTemplateRenders(t *testing.T) {
	src := string(IndexHTML())
	page := template.Must(template.New("index").Parse(src))
	data := map[string]any{
		"Email": "admin@example.com",
		"Name":  "Example Admin",
		"Brand": map[string]any{"Name": "acme", "LogoURL": "/logo.svg", "LogoEnabled": true},
	}
	var b strings.Builder
	if err := page.ExecuteTemplate(&b, "index", data); err != nil {
		t.Fatalf("render: %v", err)
	}
	out := b.String()
	if !strings.Contains(out, "admin@example.com") {
		t.Fatalf("email not rendered")
	}
	if !strings.Contains(out, "acme admin") {
		t.Fatalf("title not rendered")
	}
	// The console must not load anything from a third party.
	for _, ref := range []string{`src="http`, `href="http`, "@import"} {
		if strings.Contains(out, ref) {
			t.Fatalf("page references an external resource: %s", ref)
		}
	}
	if !strings.Contains(out, "addProvider") {
		t.Fatalf("script missing")
	}
}
