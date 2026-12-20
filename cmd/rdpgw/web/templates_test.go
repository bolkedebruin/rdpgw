package web

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The script of the default web page finds its elements by id.
// This test fails when index.html and app.js do not match.
func TestDefaultTemplateElementsMatchScript(t *testing.T) {
	dir := filepath.Join("..", "templates")
	html, err := os.ReadFile(filepath.Join(dir, "index.html"))
	if err != nil {
		t.Fatal(err)
	}
	script, err := os.ReadFile(filepath.Join(dir, "app.js"))
	if err != nil {
		t.Fatal(err)
	}

	for _, id := range []string{"serversGrid", "searchBox", "serverSearch", "searchCount", "noResults"} {
		if !strings.Contains(string(html), `id="`+id+`"`) {
			t.Errorf("index.html has no element with id %q", id)
		}
		if !strings.Contains(string(script), `getElementById('`+id+`')`) {
			t.Errorf("app.js does not use the element with id %q", id)
		}
	}
}

// The default page must show a server name as text and never as markup.
func TestDefaultScriptDoesNotBuildCardsFromStrings(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "templates", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(script), "${server.name}</") {
		t.Error("app.js puts a server name into HTML; use textContent")
	}
}
