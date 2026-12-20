package web

import (
	"os"
	"path/filepath"
	"regexp"
	"testing"
)

// The script of the default web page must not put host names or descriptions
// into the page as HTML. A host name with markup would then run in the browser.
// Text must be set with textContent.
func TestDefaultScriptDoesNotBuildHTMLFromHostData(t *testing.T) {
	script, err := os.ReadFile(filepath.Join("..", "templates", "app.js"))
	if err != nil {
		t.Fatal(err)
	}
	// innerHTML or insertAdjacentHTML with a template literal that has ${...}
	unsafe := regexp.MustCompile("(?s)(innerHTML\\s*=|insertAdjacentHTML\\([^,]*,)\\s*`[^`]*\\$\\{")
	if unsafe.Match(script) {
		t.Error("app.js builds HTML from a template string with ${...}; use createElement and textContent")
	}
}
