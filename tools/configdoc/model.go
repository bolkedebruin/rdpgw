package main

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
)

// Paths of the sources that configdoc reads, relative to the repository root.
const (
	rdpgwConfigFile = "cmd/rdpgw/config/configuration.go"
	rdpgwMainFile   = "cmd/rdpgw/main.go"
	authConfigFile  = "cmd/auth/config/configuration.go"
	authMainFile    = "cmd/auth/auth.go"
	sourceRoot      = "cmd"
)

// Directives in field doc comments. go/ast leaves them out of
// CommentGroup.Text, so they do not show in the description.
const (
	directiveDefault  = "//configdoc:default "
	directiveRequired = "//configdoc:required "
)

// program is everything configdoc documents for one binary.
type program struct {
	Name      string
	EnvPrefix string // empty when the program reads no environment variables
	Sections  []section
	Flags     []cliFlag
	// UnusedDefaults are keys in the defaults map that match no field.
	UnusedDefaults []string
	// Placeholders are the secret values that the program refuses.
	Placeholders []string
}

type section struct {
	Name  string // as passed to UnmarshalWithConf, e.g. "Server"
	List  bool   // true for a list of structs, e.g. Users
	Doc   string
	Keys  []key
	Field string // Go field name in Configuration
}

type key struct {
	Path     string // e.g. Server.HostSelection or Users[].Username
	Field    string // Go field name, e.g. HostSelection
	Section  string // e.g. Server
	Type     string // e.g. "string"
	GoType   string // e.g. "[]string"
	Default  string // literal default from the defaults map, in Go syntax
	HasDef   bool
	DefNote  string // from //configdoc:default
	Required string // from //configdoc:required
	Doc      string
	Env      string // environment variable, empty if none
}

type cliFlag struct {
	Short, Long, Default, Description string
	Repeatable                        bool
}

// envVar is an environment variable that the code reads with os.Getenv
// or os.LookupEnv.
type envVar struct {
	Name string
	File string // path relative to the root, with forward slashes
}

func parseFile(fset *token.FileSet, path string) (*ast.File, error) {
	return parser.ParseFile(fset, path, nil, parser.ParseComments)
}

// structTypes returns the struct types declared in f, with their doc comments.
func structTypes(f *ast.File) (map[string]*ast.StructType, map[string]string) {
	types := map[string]*ast.StructType{}
	docs := map[string]string{}
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.TYPE {
			continue
		}
		for _, s := range gd.Specs {
			ts := s.(*ast.TypeSpec)
			st, ok := ts.Type.(*ast.StructType)
			if !ok {
				continue
			}
			types[ts.Name.Name] = st
			doc := ts.Doc
			if doc == nil && len(gd.Specs) == 1 {
				doc = gd.Doc
			}
			if doc != nil {
				docs[ts.Name.Name] = doc.Text()
			}
		}
	}
	return types, docs
}

func findFunc(f *ast.File, name string) *ast.FuncDecl {
	for _, d := range f.Decls {
		if fd, ok := d.(*ast.FuncDecl); ok && fd.Recv == nil && fd.Name.Name == name {
			return fd
		}
	}
	return nil
}

// selectorCall reports whether call is pkg.name(...).
func selectorCall(call *ast.CallExpr, pkg, name string) bool {
	sel, ok := call.Fun.(*ast.SelectorExpr)
	if !ok || sel.Sel.Name != name {
		return false
	}
	if pkg == "" {
		return true
	}
	id, ok := sel.X.(*ast.Ident)
	return ok && id.Name == pkg
}

func stringLit(e ast.Expr) (string, bool) {
	bl, ok := e.(*ast.BasicLit)
	if !ok || bl.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(bl.Value)
	return s, err == nil
}

// loadInfo is what configdoc reads from the Load function.
type loadInfo struct {
	sections  map[string]string // Go field name in Conf -> section name
	order     []string          // Go field names in call order
	defaults  map[string]string // key -> Go literal
	envPrefix string
}

func readLoad(fn *ast.FuncDecl, fset *token.FileSet) (loadInfo, error) {
	li := loadInfo{sections: map[string]string{}, defaults: map[string]string{}}
	var err error
	ast.Inspect(fn.Body, func(n ast.Node) bool {
		if err != nil {
			return false
		}
		// A table entry {"server", &c.Server} loads a section.
		if cl, ok := n.(*ast.CompositeLit); ok && len(cl.Elts) == 2 {
			name, ok1 := stringLit(cl.Elts[0])
			ue, ok2 := cl.Elts[1].(*ast.UnaryExpr)
			if ok1 && ok2 && ue.Op == token.AND {
				if sel, ok := ue.X.(*ast.SelectorExpr); ok {
					li.sections[sel.Sel.Name] = name
					li.order = append(li.order, sel.Sel.Name)
				}
			}
			return true
		}
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch {
		case selectorCall(call, "", "UnmarshalWithConf") && len(call.Args) >= 2:
			name, ok := stringLit(call.Args[0])
			if !ok {
				// A loop over a table of sections; the table entries are
				// read as composite literals.
				return true
			}
			ue, ok := call.Args[1].(*ast.UnaryExpr)
			if !ok {
				err = fmt.Errorf("%s: UnmarshalWithConf target is not &Conf.X", fset.Position(call.Pos()))
				return false
			}
			sel, ok := ue.X.(*ast.SelectorExpr)
			if !ok {
				err = fmt.Errorf("%s: UnmarshalWithConf target is not &Conf.X", fset.Position(call.Pos()))
				return false
			}
			li.sections[sel.Sel.Name] = name
			li.order = append(li.order, sel.Sel.Name)
		case selectorCall(call, "confmap", "Provider") && len(call.Args) >= 1:
			if _, ok := call.Args[0].(*ast.Ident); ok {
				// The defaults are a package variable; readConfig reads them.
				return true
			}
			cl, ok := call.Args[0].(*ast.CompositeLit)
			if !ok {
				err = fmt.Errorf("%s: confmap.Provider without a map literal", fset.Position(call.Pos()))
				return false
			}
			for _, elt := range cl.Elts {
				kv := elt.(*ast.KeyValueExpr)
				k, ok := stringLit(kv.Key)
				if !ok {
					err = fmt.Errorf("%s: default key is not a string literal", fset.Position(kv.Pos()))
					return false
				}
				li.defaults[k] = exprString(kv.Value)
			}
		case (selectorCall(call, "env", "ProviderWithValue") || selectorCall(call, "env", "Provider")) && len(call.Args) >= 1:
			p, ok := stringLit(call.Args[0])
			if !ok {
				err = fmt.Errorf("%s: env provider without a string literal prefix", fset.Position(call.Pos()))
				return false
			}
			li.envPrefix = p
		}
		return true
	})
	return li, err
}

// readDefaultsVar adds the entries of a package variable named defaults,
// a map literal, to defs.
func readDefaultsVar(f *ast.File, defs map[string]string) error {
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		for _, spec := range gd.Specs {
			vs := spec.(*ast.ValueSpec)
			for i, n := range vs.Names {
				if n.Name != "defaults" || i >= len(vs.Values) {
					continue
				}
				cl, ok := vs.Values[i].(*ast.CompositeLit)
				if !ok {
					return fmt.Errorf("defaults is not a map literal")
				}
				for _, elt := range cl.Elts {
					kv := elt.(*ast.KeyValueExpr)
					k, ok := stringLit(kv.Key)
					if !ok {
						return fmt.Errorf("default key is not a string literal")
					}
					defs[k] = exprString(kv.Value)
				}
			}
		}
	}
	return nil
}

func exprString(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.BasicLit:
		return v.Value
	case *ast.Ident:
		return v.Name
	case *ast.UnaryExpr:
		return v.Op.String() + exprString(v.X)
	}
	return fmt.Sprintf("%T", e)
}

func typeString(e ast.Expr) string {
	switch v := e.(type) {
	case *ast.Ident:
		return v.Name
	case *ast.ArrayType:
		return "[]" + typeString(v.Elt)
	case *ast.SelectorExpr:
		return typeString(v.X) + "." + v.Sel.Name
	case *ast.StarExpr:
		return "*" + typeString(v.X)
	}
	return fmt.Sprintf("%T", e)
}

func humanType(goType string) (string, error) {
	switch goType {
	case "string":
		return "string", nil
	case "int":
		return "integer", nil
	case "bool":
		return "boolean", nil
	case "[]string":
		return "list of strings", nil
	case "[]int":
		return "list of integers", nil
	}
	return "", fmt.Errorf("configdoc does not know how to describe Go type %s", goType)
}

// directives returns the configdoc directives of a comment group.
func directives(cg *ast.CommentGroup) (def, req string) {
	if cg == nil {
		return
	}
	for _, c := range cg.List {
		switch {
		case strings.HasPrefix(c.Text, directiveDefault):
			def = strings.TrimSpace(strings.TrimPrefix(c.Text, directiveDefault))
		case strings.HasPrefix(c.Text, directiveRequired):
			req = strings.TrimSpace(strings.TrimPrefix(c.Text, directiveRequired))
		}
	}
	return
}

// readConfig reads a config package file: the Configuration struct, the
// section structs and the Load function.
func readConfig(root, rel, name string) (program, error) {
	p := program{Name: name}
	fset := token.NewFileSet()
	f, err := parseFile(fset, filepath.Join(root, rel))
	if err != nil {
		return p, err
	}
	types, typeDocs := structTypes(f)
	top, ok := types["Configuration"]
	if !ok {
		return p, fmt.Errorf("%s: no Configuration struct", rel)
	}
	load := findFunc(f, "load")
	if load == nil {
		load = findFunc(f, "Load")
	}
	if load == nil {
		return p, fmt.Errorf("%s: no load or Load function", rel)
	}
	li, err := readLoad(load, fset)
	if err != nil {
		return p, err
	}
	if err := readDefaultsVar(f, li.defaults); err != nil {
		return p, fmt.Errorf("%s: %w", rel, err)
	}
	// Names are not case sensitive: compare defaults in lower case.
	lowerDefaults := make(map[string]string, len(li.defaults))
	for k, v := range li.defaults {
		lowerDefaults[strings.ToLower(k)] = v
	}
	p.EnvPrefix = li.envPrefix
	consts := stringConsts(f)
	p.Placeholders = readStringSlice(f, "knownDefaultSecrets")

	usedDefaults := map[string]bool{}
	for _, fld := range top.Fields.List {
		for _, fname := range fld.Names {
			secName, ok := li.sections[fname.Name]
			if !ok {
				return p, fmt.Errorf("%s: Configuration.%s is never loaded with UnmarshalWithConf", rel, fname.Name)
			}
			// Section names are not case sensitive; document the field name.
			secName = fname.Name
			sec := section{Name: secName, Field: fname.Name}
			var elem ast.Expr = fld.Type
			if at, ok := elem.(*ast.ArrayType); ok {
				sec.List = true
				elem = at.Elt
			}
			id, ok := elem.(*ast.Ident)
			if !ok {
				return p, fmt.Errorf("%s: Configuration.%s is not a struct of this package", rel, fname.Name)
			}
			st, ok := types[id.Name]
			if !ok {
				return p, fmt.Errorf("%s: type %s not found", rel, id.Name)
			}
			sec.Doc = sectionDoc(fld.Doc, typeDocs[id.Name], id.Name, secName, sec.List)
			// addKeys adds the keys of the struct st. prefix is the path of
			// the struct below the section, with a dot at its end: empty
			// for the section itself, "Helper." for a struct Helper in it.
			var addKeys func(st *ast.StructType, typeName, prefix string) error
			addKeys = func(st *ast.StructType, typeName, prefix string) error {
				for _, sf := range st.Fields.List {
					if len(sf.Names) == 0 {
						return fmt.Errorf("%s: embedded field in %s is not supported", rel, typeName)
					}
					if sf.Tag == nil {
						return fmt.Errorf("%s: %s.%s has no koanf tag", rel, typeName, sf.Names[0].Name)
					}
					tagv, _ := strconv.Unquote(sf.Tag.Value)
					tag := reflect.StructTag(tagv).Get("koanf")
					for _, n := range sf.Names {
						if !strings.EqualFold(tag, n.Name) {
							return fmt.Errorf("%s: %s.%s: koanf tag %q differs from the field name; configdoc documents the field name", rel, typeName, n.Name, tag)
						}
					}
					goType := typeString(sf.Type)
					// A struct of this package in a section: its fields are
					// keys with a longer path, such as Auth.Helper.Timeout.
					if nested, ok := types[goType]; ok {
						if sec.List || p.EnvPrefix != "" {
							return fmt.Errorf("%s: %s.%s: configdoc supports a struct in a section only without a list and without environment variables", rel, typeName, sf.Names[0].Name)
						}
						for _, n := range sf.Names {
							if err := addKeys(nested, goType, prefix+n.Name+"."); err != nil {
								return err
							}
						}
						continue
					}
					ht, err := humanType(goType)
					if err != nil {
						return fmt.Errorf("%s: %s.%s: %w", rel, typeName, sf.Names[0].Name, err)
					}
					def, req := directives(sf.Doc)
					doc := ""
					if sf.Doc != nil {
						doc = sf.Doc.Text()
					}
					for _, n := range sf.Names {
						k := key{
							Field:    n.Name,
							Section:  secName,
							GoType:   goType,
							Type:     ht,
							DefNote:  def,
							Required: req,
							Doc:      doc,
						}
						if sec.List {
							k.Path = secName + "[]." + n.Name
						} else {
							k.Path = secName + "." + prefix + n.Name
							if v, ok := lowerDefaults[strings.ToLower(k.Path)]; ok {
								// A default can be a string constant of the package.
								if c, ok := consts[v]; ok {
									v = c
								}
								k.Default, k.HasDef = v, true
								usedDefaults[strings.ToLower(k.Path)] = true
							}
							if p.EnvPrefix != "" {
								k.Env = p.EnvPrefix + envWords(secName) + "__" + envWords(n.Name)
							}
						}
						if strings.TrimSpace(doc) == "" {
							return fmt.Errorf("%s: %s has no doc comment", rel, k.Path)
						}
						sec.Keys = append(sec.Keys, k)
					}
				}
				return nil
			}
			if err := addKeys(st, id.Name, ""); err != nil {
				return p, err
			}
			p.Sections = append(p.Sections, sec)
		}
	}
	for k := range li.defaults {
		if !usedDefaults[strings.ToLower(k)] {
			p.UnusedDefaults = append(p.UnusedDefaults, k)
		}
	}
	sort.Strings(p.UnusedDefaults)
	return p, nil
}

// stringConsts returns the string constants of f, each as a Go literal.
func stringConsts(f *ast.File) map[string]string {
	out := map[string]string{}
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.CONST {
			continue
		}
		for _, s := range gd.Specs {
			vs := s.(*ast.ValueSpec)
			for i, n := range vs.Names {
				if i >= len(vs.Values) {
					continue
				}
				if bl, ok := vs.Values[i].(*ast.BasicLit); ok && bl.Kind == token.STRING {
					out[n.Name] = bl.Value
				}
			}
		}
	}
	return out
}

func readStringSlice(f *ast.File, name string) []string {
	var out []string
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		for _, s := range gd.Specs {
			vs := s.(*ast.ValueSpec)
			for i, n := range vs.Names {
				if n.Name != name || i >= len(vs.Values) {
					continue
				}
				cl, ok := vs.Values[i].(*ast.CompositeLit)
				if !ok {
					continue
				}
				for _, e := range cl.Elts {
					if s, ok := stringLit(e); ok {
						out = append(out, s)
					}
				}
			}
		}
	}
	return out
}

// envWords converts a Go field name to the upper-case words of its
// environment variable: HostSelection -> HOST_SELECTION,
// PAATokenSigningKey -> PAA_TOKEN_SIGNING_KEY, GatewayAddressIPv4 ->
// GATEWAY_ADDRESS_IPV4, Krb5Conf -> KRB5_CONF.
func envWords(name string) string {
	var words []string
	r := []rune(name)
	start := 0
	isUpper := func(c rune) bool { return c >= 'A' && c <= 'Z' }
	isLower := func(c rune) bool { return c >= 'a' && c <= 'z' }
	isDigit := func(c rune) bool { return c >= '0' && c <= '9' }
	for i := 1; i < len(r); i++ {
		split := false
		switch {
		case isUpper(r[i]) && (isLower(r[i-1]) || isDigit(r[i-1])):
			split = true
		case isUpper(r[i]) && isUpper(r[i-1]) && i+1 < len(r) && isLower(r[i+1]) && i-start >= 2:
			// end of an acronym of two or more letters: PAAToken
			split = true
		}
		if split {
			words = append(words, string(r[start:i]))
			start = i
		}
	}
	words = append(words, string(r[start:]))
	return strings.ToUpper(strings.Join(words, "_"))
}

// readFlags reads the go-flags option struct named opts in a main file.
func readFlags(root, rel string) ([]cliFlag, error) {
	fset := token.NewFileSet()
	f, err := parseFile(fset, filepath.Join(root, rel))
	if err != nil {
		return nil, err
	}
	var st *ast.StructType
	for _, d := range f.Decls {
		gd, ok := d.(*ast.GenDecl)
		if !ok || gd.Tok != token.VAR {
			continue
		}
		for _, s := range gd.Specs {
			vs := s.(*ast.ValueSpec)
			if len(vs.Names) == 1 && vs.Names[0].Name == "opts" {
				st, _ = vs.Type.(*ast.StructType)
			}
		}
	}
	if st == nil {
		return nil, fmt.Errorf("%s: no opts struct", rel)
	}
	var out []cliFlag
	for _, fld := range st.Fields.List {
		if fld.Tag == nil {
			continue
		}
		tagv, _ := strconv.Unquote(fld.Tag.Value)
		tag := reflect.StructTag(tagv)
		fl := cliFlag{
			Short:       tag.Get("short"),
			Long:        tag.Get("long"),
			Default:     tag.Get("default"),
			Description: tag.Get("description"),
		}
		_, fl.Repeatable = fld.Type.(*ast.ArrayType)
		if fl.Long == "" && fl.Short == "" {
			continue
		}
		out = append(out, fl)
	}
	return out, nil
}

// readEnvReads finds os.Getenv and os.LookupEnv calls with a literal name
// in the non-test Go files under dir.
func readEnvReads(root, dir string) ([]envVar, error) {
	var out []envVar
	fset := token.NewFileSet()
	err := filepath.Walk(filepath.Join(root, dir), func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return nil
		}
		f, err := parseFile(fset, path)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(n ast.Node) bool {
			call, ok := n.(*ast.CallExpr)
			if !ok || len(call.Args) != 1 {
				return true
			}
			if !selectorCall(call, "os", "Getenv") && !selectorCall(call, "os", "LookupEnv") {
				return true
			}
			name, ok := stringLit(call.Args[0])
			if !ok {
				return true
			}
			rel, _ := filepath.Rel(root, fset.Position(call.Pos()).Filename)
			out = append(out, envVar{Name: name, File: filepath.ToSlash(rel)})
			return true
		})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, err
}

// sectionDoc returns the description of a section: the doc comment of the
// field in Configuration, then the doc comment of the struct type. A type
// doc that starts with the type name starts with the section name instead.
func sectionDoc(field *ast.CommentGroup, typeDoc, typeName, secName string, list bool) string {
	var parts []string
	if field != nil {
		text := field.Text()
		if strings.HasPrefix(text, secName+" ") {
			text = "`" + secName + "`" + strings.TrimPrefix(text, secName)
		}
		parts = append(parts, text)
	}
	if strings.HasPrefix(typeDoc, typeName+" ") {
		rest := strings.TrimPrefix(typeDoc, typeName+" ")
		if list {
			typeDoc = "Each entry of `" + secName + "` " + rest
		} else {
			typeDoc = "The `" + secName + "` section " + rest
		}
	}
	if typeDoc != "" {
		parts = append(parts, typeDoc)
	}
	return strings.Join(parts, "\n")
}
