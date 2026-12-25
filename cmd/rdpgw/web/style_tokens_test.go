package web

import (
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// docs/web-design-system.md gives the rules that these tests keep.

func readStyleSheet(t *testing.T) string {
	t.Helper()
	css, err := os.ReadFile(filepath.Join("..", "templates", "style.css"))
	if err != nil {
		t.Fatal(err)
	}
	return string(css)
}

var (
	rootBlock = regexp.MustCompile(`:root\s*\{([^}]*)\}`)
	tokenDef  = regexp.MustCompile(`(--[a-z0-9-]+):\s*([^;]+);`)
)

// rootTokens returns the tokens of each :root block, in order of appearance.
// The first block is the light set. The second is the dark set.
func rootTokens(text string) []map[string]string {
	var blocks []map[string]string
	for _, block := range rootBlock.FindAllStringSubmatch(text, -1) {
		tokens := map[string]string{}
		for _, def := range tokenDef.FindAllStringSubmatch(block[1], -1) {
			tokens[def[1]] = strings.TrimSpace(def[2])
		}
		blocks = append(blocks, tokens)
	}
	return blocks
}

// A rule must not write a fixed value for spacing, font size, shadow or colour.
// The token definitions are the only place for them.
func TestStyleSheetUsesTokens(t *testing.T) {
	css := readStyleSheet(t)

	fixedSize := regexp.MustCompile(`^\s*(padding|margin|margin-top|margin-bottom|gap|font-size|box-shadow):\s*[^;]*([0-9.]+(rem|px|em)|rgb\()`)
	fixedColour := regexp.MustCompile(`#[0-9a-fA-F]{3,8}\b|\b(rgb|rgba|hsl|oklch|oklab|lab)\(`)

	inTokens := false
	for i, line := range strings.Split(css, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "--") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*") {
			continue
		}
		if strings.HasPrefix(trimmed, ":root") {
			inTokens = true
		}
		if inTokens {
			if trimmed == "}" {
				inTokens = false
			}
			continue
		}
		if fixedSize.MatchString(line) {
			t.Errorf("style.css line %d writes a fixed size, use a token: %s", i+1, trimmed)
		}
		if fixedColour.MatchString(line) {
			t.Errorf("style.css line %d writes a colour, use a token: %s", i+1, trimmed)
		}
	}
}

// The look has no gradient, no shadow, no blur and no animation (design rule: neutral, flat, quiet).
func TestStyleSheetHasNoDecoration(t *testing.T) {
	css := readStyleSheet(t)
	for _, word := range []string{"gradient(", "box-shadow", "backdrop-filter", "filter:", "animation", "transition", "@keyframes"} {
		if strings.Contains(css, word) {
			t.Errorf("style.css uses %q. The design system has no decoration", word)
		}
	}
	if strings.Contains(fallbackHTMLTemplate, "gradient(") {
		t.Error("the built-in page uses a gradient")
	}
}

// oklchToLuminance converts an oklch(L C H) value to its relative luminance (WCAG 2.2).
func oklchToLuminance(t *testing.T, value string) float64 {
	t.Helper()
	m := regexp.MustCompile(`^oklch\(\s*([0-9.]+)\s+([0-9.]+)\s+([0-9.]+)\s*\)$`).FindStringSubmatch(value)
	if m == nil {
		t.Fatalf("cannot read the colour %q: use oklch(L C H)", value)
	}
	l, _ := strconv.ParseFloat(m[1], 64)
	c, _ := strconv.ParseFloat(m[2], 64)
	h, _ := strconv.ParseFloat(m[3], 64)
	a := c * math.Cos(h*math.Pi/180)
	b := c * math.Sin(h*math.Pi/180)

	l_ := math.Pow(l+0.3963377774*a+0.2158037573*b, 3)
	m_ := math.Pow(l-0.1055613458*a-0.0638541728*b, 3)
	s_ := math.Pow(l-0.0894841775*a-1.2914855480*b, 3)

	clip := func(x float64) float64 { return math.Min(1, math.Max(0, x)) }
	r := clip(4.0767416621*l_ - 3.3077115913*m_ + 0.2309699292*s_)
	g := clip(-1.2684380046*l_ + 2.6097574011*m_ - 0.3413193965*s_)
	bl := clip(-0.0041960863*l_ - 0.7034186147*m_ + 1.7076147010*s_)
	return 0.2126*r + 0.7152*g + 0.0722*bl
}

func contrast(t *testing.T, tokens map[string]string, fg, bg string) float64 {
	t.Helper()
	f, ok := tokens[fg]
	if !ok {
		t.Fatalf("token %s is missing", fg)
	}
	b, ok := tokens[bg]
	if !ok {
		t.Fatalf("token %s is missing", bg)
	}
	lf, lb := oklchToLuminance(t, f), oklchToLuminance(t, b)
	if lf < lb {
		lf, lb = lb, lf
	}
	return (lf + 0.05) / (lb + 0.05)
}

// WCAG 2.2 AA: 4.5 to 1 for text (1.4.3) and 3 to 1 for icons and the border of a component (1.4.11).
func TestColourContrast(t *testing.T) {
	blocks := rootTokens(readStyleSheet(t))
	if len(blocks) != 2 {
		t.Fatalf("style.css has %d :root blocks, want 2 (light and dark)", len(blocks))
	}

	pairs := []struct {
		fg, bg string
		min    float64
		use    string
	}{
		{"--foreground", "--background", 4.5, "text on the page"},
		{"--foreground", "--hover", 4.5, "text on a hovered row"},
		{"--muted-foreground", "--background", 4.5, "secondary text on the page"},
		{"--muted-foreground", "--hover", 4.5, "secondary text on a hovered row"},
		{"--accent", "--background", 4.5, "action text on the page"},
		{"--accent", "--hover", 4.5, "action text on a hovered row"},
		{"--destructive", "--background", 3, "border of an error message"},
	}
	for i, name := range []string{"light", "dark"} {
		tokens := map[string]string{}
		for k, v := range blocks[0] {
			tokens[k] = v
		}
		for k, v := range blocks[i] { // the dark block overrides the light one
			tokens[k] = v
		}
		for _, p := range pairs {
			got := contrast(t, tokens, p.fg, p.bg)
			t.Logf("%-5s %-34s %s on %s = %.1f", name, p.use, p.fg, p.bg, got)
			if got < p.min {
				t.Errorf("%s: %s (%s on %s) has contrast %.2f, want at least %.1f", name, p.use, p.fg, p.bg, got, p.min)
			}
		}
	}
}

// The built-in page repeats the colour tokens of style.css. The values must match.
func TestBuiltInPageUsesTheColoursOfTheStyleSheet(t *testing.T) {
	sheet := rootTokens(readStyleSheet(t))
	builtIn := rootTokens(fallbackHTMLTemplate)
	if len(builtIn) != len(sheet) {
		t.Fatalf("the built-in page has %d :root blocks, style.css has %d", len(builtIn), len(sheet))
	}
	for i := range builtIn {
		for name, value := range builtIn[i] {
			if want, ok := sheet[i][name]; !ok || want != value {
				t.Errorf("block %d: %s is %q in the built-in page and %q in style.css", i, name, value, want)
			}
		}
	}
}
