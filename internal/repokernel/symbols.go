package repokernel

import (
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// defSpan is a complete definition located in a source file (1-based, inclusive).
type defSpan struct {
	Name  string
	Kind  string
	Start int
	End   int
}

func (d defSpan) contains(line int) bool { return d.Start <= line && line <= d.End }

// callSite is a reference to a symbol at a given line.
type callSite struct {
	Line int
}

type langLocator interface {
	// definitions returns every definition named sym. constOnly restricts the
	// result to constant-like declarations.
	definitions(src []byte, lines []string, sym string, constOnly bool) []defSpan
	// enclosing returns all named definitions usable as call-site containers.
	enclosing(src []byte, lines []string) []defSpan
	// callSites returns lines referencing sym as a call (or operator use).
	callSites(src []byte, lines []string, sym string) []callSite
}

func languageOf(rel string) (string, langLocator) {
	switch strings.ToLower(filepath.Ext(rel)) {
	case ".go":
		return "go", goLocator{}
	case ".py", ".pyi":
		return "python", pyLocator{}
	case ".tla":
		return "tlaplus", tlaLocator{}
	case ".js", ".jsx", ".ts", ".tsx", ".java", ".c", ".h", ".cc", ".cpp", ".hpp", ".rs", ".kt", ".swift", ".scala", ".cs", ".php":
		return "brace", braceLocator{}
	}
	return "", nil
}

var symbolPattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)?$`)

// ---------------------------------------------------------------- Go

type goLocator struct{}

func (goLocator) parse(src []byte) (*token.FileSet, *ast.File, bool) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "src.go", src, parser.ParseComments|parser.SkipObjectResolution)
	if err != nil || f == nil {
		return nil, nil, false
	}
	return fset, f, true
}

func recvTypeName(fd *ast.FuncDecl) string {
	if fd.Recv == nil || len(fd.Recv.List) == 0 {
		return ""
	}
	t := fd.Recv.List[0].Type
	for {
		switch x := t.(type) {
		case *ast.StarExpr:
			t = x.X
		case *ast.IndexExpr:
			t = x.X
		case *ast.IndexListExpr:
			t = x.X
		case *ast.Ident:
			return x.Name
		default:
			return ""
		}
	}
}

func goDocStart(fset *token.FileSet, doc *ast.CommentGroup, pos token.Pos) int {
	if doc != nil {
		return fset.Position(doc.Pos()).Line
	}
	return fset.Position(pos).Line
}

func (g goLocator) definitions(src []byte, lines []string, sym string, constOnly bool) []defSpan {
	fset, f, ok := g.parse(src)
	if !ok {
		return braceLocator{}.definitions(src, lines, sym, constOnly)
	}
	recv, name := "", sym
	if i := strings.Index(sym, "."); i >= 0 {
		recv, name = sym[:i], sym[i+1:]
	}
	var out []defSpan
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			if constOnly || d.Name.Name != name {
				continue
			}
			rt := recvTypeName(d)
			if recv != "" && rt != recv {
				continue
			}
			kind, full := "func", d.Name.Name
			if rt != "" {
				kind, full = "method", rt+"."+d.Name.Name
			}
			out = append(out, defSpan{Name: full, Kind: kind, Start: goDocStart(fset, d.Doc, d.Pos()), End: fset.Position(d.End()).Line})
		case *ast.GenDecl:
			if recv != "" {
				continue
			}
			if constOnly && d.Tok != token.CONST && d.Tok != token.VAR {
				continue
			}
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					if s.Name.Name != name {
						continue
					}
					kind := "type"
					switch s.Type.(type) {
					case *ast.StructType:
						kind = "struct"
					case *ast.InterfaceType:
						kind = "interface"
					}
					span := defSpan{Name: name, Kind: kind}
					if d.Lparen.IsValid() {
						span.Start, span.End = goDocStart(fset, s.Doc, s.Pos()), fset.Position(s.End()).Line
					} else {
						span.Start, span.End = goDocStart(fset, d.Doc, d.Pos()), fset.Position(d.End()).Line
					}
					out = append(out, span)
				case *ast.ValueSpec:
					for _, n := range s.Names {
						if n.Name != name {
							continue
						}
						// A grouped const/var block is returned whole so iota and
						// implicit repetition stay interpretable.
						out = append(out, defSpan{
							Name:  name,
							Kind:  d.Tok.String(),
							Start: goDocStart(fset, d.Doc, d.Pos()),
							End:   fset.Position(d.End()).Line,
						})
					}
				}
			}
		}
	}
	if constOnly {
		sort.SliceStable(out, func(i, j int) bool { return out[i].Kind == "const" && out[j].Kind != "const" })
	}
	return out
}

func (g goLocator) enclosing(src []byte, lines []string) []defSpan {
	fset, f, ok := g.parse(src)
	if !ok {
		return braceLocator{}.enclosing(src, lines)
	}
	var out []defSpan
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			name, kind := d.Name.Name, "func"
			if rt := recvTypeName(d); rt != "" {
				name, kind = rt+"."+name, "method"
			}
			out = append(out, defSpan{Name: name, Kind: kind, Start: goDocStart(fset, d.Doc, d.Pos()), End: fset.Position(d.End()).Line})
		case *ast.GenDecl:
			if d.Tok == token.VAR {
				out = append(out, defSpan{Name: "var", Kind: "var", Start: goDocStart(fset, d.Doc, d.Pos()), End: fset.Position(d.End()).Line})
			}
		}
	}
	return out
}

func (g goLocator) callSites(src []byte, lines []string, sym string) []callSite {
	fset, f, ok := g.parse(src)
	if !ok {
		return braceLocator{}.callSites(src, lines, sym)
	}
	name := sym
	if i := strings.LastIndex(sym, "."); i >= 0 {
		name = sym[i+1:]
	}
	seen := map[int]bool{}
	var out []callSite
	ast.Inspect(f, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		hit := false
		switch fn := call.Fun.(type) {
		case *ast.Ident:
			hit = fn.Name == name
		case *ast.SelectorExpr:
			hit = fn.Sel.Name == name
		case *ast.IndexExpr:
			if id, ok := fn.X.(*ast.Ident); ok {
				hit = id.Name == name
			}
		}
		if hit {
			line := fset.Position(call.Pos()).Line
			if !seen[line] {
				seen[line] = true
				out = append(out, callSite{Line: line})
			}
		}
		return true
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Line < out[j].Line })
	return out
}

// ---------------------------------------------------------------- Python

type pyLocator struct{}

var pyDefRe = regexp.MustCompile(`^(\s*)(?:async\s+def|def|class)\s+([A-Za-z_][A-Za-z0-9_]*)`)

// pyScan tracks bracket depth and triple-quoted strings across lines.
type pyScan struct {
	depth  int
	triple string
}

func (s *pyScan) feed(line string) {
	for i := 0; i < len(line); i++ {
		if s.triple != "" {
			if strings.HasPrefix(line[i:], s.triple) {
				i += 2
				s.triple = ""
			}
			continue
		}
		c := line[i]
		switch {
		case c == '#':
			return
		case strings.HasPrefix(line[i:], `"""`) || strings.HasPrefix(line[i:], `'''`):
			s.triple = line[i : i+3]
			i += 2
		case c == '"' || c == '\'':
			for j := i + 1; j < len(line); j++ {
				if line[j] == '\\' {
					j++
					continue
				}
				if line[j] == c {
					i = j
					break
				}
				if j == len(line)-1 {
					i = j
				}
			}
		case c == '(' || c == '[' || c == '{':
			s.depth++
		case c == ')' || c == ']' || c == '}':
			if s.depth > 0 {
				s.depth--
			}
		}
	}
}

func indentOf(line string) int {
	n := 0
	for _, r := range line {
		switch r {
		case ' ':
			n++
		case '\t':
			n += 8 - n%8
		default:
			return n
		}
	}
	return n
}

func isBlankOrComment(line string) bool {
	t := strings.TrimSpace(line)
	return t == "" || strings.HasPrefix(t, "#")
}

// pyBlockEnd returns the last line (1-based) of the indented block whose
// header starts at idx (0-based).
func pyBlockEnd(lines []string, idx int) int {
	base := indentOf(lines[idx])
	var sc pyScan
	i := idx
	// Header (possibly multi-line signature) ends at depth 0.
	for ; i < len(lines); i++ {
		sc.feed(lines[i])
		if sc.depth == 0 && sc.triple == "" {
			break
		}
	}
	if i >= len(lines) {
		return len(lines)
	}
	end := i
	header := strings.TrimSpace(stripPyComment(lines[i]))
	if !strings.HasSuffix(header, ":") {
		// One-line body such as "def f(): return 1".
		return end + 1
	}
	for j := i + 1; j < len(lines); j++ {
		line := lines[j]
		inString := sc.triple != ""
		if !inString {
			if isBlankOrComment(line) {
				continue
			}
			if indentOf(line) <= base {
				break
			}
		}
		sc.feed(line)
		end = j
	}
	return end + 1
}

func stripPyComment(line string) string {
	for i := 0; i < len(line); i++ {
		if line[i] == '#' {
			// Only strip when not inside a simple string literal.
			if strings.Count(line[:i], `"`)%2 == 0 && strings.Count(line[:i], `'`)%2 == 0 {
				return line[:i]
			}
		}
	}
	return line
}

func pyDecoratorStart(lines []string, idx int) int {
	base := indentOf(lines[idx])
	start := idx
	for k := idx - 1; k >= 0; k-- {
		t := strings.TrimSpace(lines[k])
		if strings.HasPrefix(t, "@") && indentOf(lines[k]) == base {
			start = k
			continue
		}
		break
	}
	return start + 1
}

func (p pyLocator) allDefs(lines []string) []defSpan {
	var out []defSpan
	var sc pyScan
	for i, line := range lines {
		inString := sc.triple != ""
		if !inString {
			if m := pyDefRe.FindStringSubmatch(line); m != nil {
				kind := "def"
				if strings.HasPrefix(strings.TrimSpace(line), "class") {
					kind = "class"
				}
				out = append(out, defSpan{Name: m[2], Kind: kind, Start: pyDecoratorStart(lines, i), End: pyBlockEnd(lines, i)})
			}
		}
		sc.feed(line)
	}
	return out
}

func (p pyLocator) definitions(src []byte, lines []string, sym string, constOnly bool) []defSpan {
	name := sym
	if i := strings.LastIndex(sym, "."); i >= 0 {
		name = sym[i+1:]
	}
	var out []defSpan
	if !constOnly {
		for _, d := range p.allDefs(lines) {
			if d.Name == name {
				out = append(out, d)
			}
		}
		return out
	}
	assignRe := regexp.MustCompile(`^(\s*)` + regexp.QuoteMeta(name) + `\s*(?::[^=]+)?=[^=]`)
	var sc pyScan
	for i := 0; i < len(lines); i++ {
		if sc.triple == "" && sc.depth == 0 && assignRe.MatchString(lines[i]) {
			end := i
			var st pyScan
			for j := i; j < len(lines); j++ {
				st.feed(lines[j])
				end = j
				if st.depth == 0 && st.triple == "" && !strings.HasSuffix(strings.TrimRight(lines[j], " \t"), "\\") {
					break
				}
			}
			out = append(out, defSpan{Name: name, Kind: "const", Start: i + 1, End: end + 1})
		}
		sc.feed(lines[i])
	}
	sort.SliceStable(out, func(i, j int) bool { return indentOf(lines[out[i].Start-1]) < indentOf(lines[out[j].Start-1]) })
	return out
}

func (p pyLocator) enclosing(src []byte, lines []string) []defSpan { return p.allDefs(lines) }

func (p pyLocator) callSites(src []byte, lines []string, sym string) []callSite {
	name := sym
	if i := strings.LastIndex(sym, "."); i >= 0 {
		name = sym[i+1:]
	}
	re := regexp.MustCompile(`(^|[^A-Za-z0-9_])` + regexp.QuoteMeta(name) + `\s*\(`)
	var out []callSite
	var sc pyScan
	for i, line := range lines {
		if sc.triple == "" && re.MatchString(stripPyComment(line)) && !pyDefRe.MatchString(line) {
			out = append(out, callSite{Line: i + 1})
		}
		sc.feed(line)
	}
	return out
}

// ---------------------------------------------------------------- TLA+

type tlaLocator struct{}

var (
	tlaDefRe      = regexp.MustCompile(`^(\s*)(?:LOCAL\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*(\([^=]*\)|\[[^=]*\])?\s*==`)
	tlaBoundaryRe = regexp.MustCompile(`^(?:LOCAL|RECURSIVE|THEOREM|LEMMA|COROLLARY|PROPOSITION|ASSUME|ASSUMPTION|AXIOM|CONSTANTS?|VARIABLES?|INSTANCE|EXTENDS|PROOF|USE|HIDE)\b|^-{4,}|^={4,}`)
	tlaConstRe    = regexp.MustCompile(`^\s*CONSTANTS?\b`)
)

func tlaIsComment(line string) bool {
	t := strings.TrimSpace(line)
	return t == "" || strings.HasPrefix(t, `\*`) || strings.HasPrefix(t, "(*")
}

func (t tlaLocator) allDefs(lines []string) []defSpan {
	var starts []int
	var names []string
	for i, line := range lines {
		if m := tlaDefRe.FindStringSubmatch(line); m != nil && m[1] == "" {
			starts = append(starts, i)
			names = append(names, m[2])
		}
	}
	var out []defSpan
	for k, s := range starts {
		limit := len(lines)
		if k+1 < len(starts) {
			limit = starts[k+1]
		}
		for j := s + 1; j < limit; j++ {
			if tlaBoundaryRe.MatchString(lines[j]) {
				limit = j
				break
			}
		}
		end := limit - 1
		for end > s && (tlaIsComment(lines[end]) && indentOf(lines[end]) == 0 || strings.TrimSpace(lines[end]) == "") {
			end--
		}
		out = append(out, defSpan{Name: names[k], Kind: "operator", Start: s + 1, End: end + 1})
	}
	return out
}

func (t tlaLocator) definitions(src []byte, lines []string, sym string, constOnly bool) []defSpan {
	var out []defSpan
	if constOnly {
		nameRe := regexp.MustCompile(`(^|[^A-Za-z0-9_])` + regexp.QuoteMeta(sym) + `($|[^A-Za-z0-9_])`)
		for i := 0; i < len(lines); i++ {
			if !tlaConstRe.MatchString(lines[i]) {
				continue
			}
			end := i
			for j := i + 1; j < len(lines); j++ {
				if strings.TrimSpace(lines[j]) == "" || indentOf(lines[j]) == 0 || tlaDefRe.MatchString(lines[j]) {
					break
				}
				end = j
			}
			for j := i; j <= end; j++ {
				body := lines[j]
				if j == i {
					body = tlaConstRe.ReplaceAllString(body, "")
				}
				if c := strings.Index(body, `\*`); c >= 0 {
					body = body[:c]
				}
				if nameRe.MatchString(body) {
					out = append(out, defSpan{Name: sym, Kind: "constant", Start: i + 1, End: end + 1})
					break
				}
			}
			i = end
		}
	}
	for _, d := range t.allDefs(lines) {
		if d.Name == sym {
			out = append(out, d)
		}
	}
	return out
}

func (t tlaLocator) enclosing(src []byte, lines []string) []defSpan { return t.allDefs(lines) }

func (t tlaLocator) callSites(src []byte, lines []string, sym string) []callSite {
	re := regexp.MustCompile(`(^|[^A-Za-z0-9_])` + regexp.QuoteMeta(sym) + `($|[^A-Za-z0-9_])`)
	var out []callSite
	for i, line := range lines {
		code := line
		if c := strings.Index(code, `\*`); c >= 0 {
			code = code[:c]
		}
		if !re.MatchString(code) || tlaConstRe.MatchString(line) {
			continue
		}
		if m := tlaDefRe.FindStringSubmatch(line); m != nil && m[2] == sym {
			continue
		}
		out = append(out, callSite{Line: i + 1})
	}
	return out
}

// ---------------------------------------------------------------- brace languages

type braceLocator struct{}

var braceDeclWords = `(?:func|function|def|class|interface|struct|enum|type|fn|impl|trait|const|let|var|static|public|private|protected|internal|export|async|override|final|abstract|void|int|long|bool|boolean|string|String)`

func braceDeclRe(name string) *regexp.Regexp {
	return regexp.MustCompile(`^\s*(?:` + braceDeclWords + `\b[^;=]*?)?\b` + regexp.QuoteMeta(name) + `\b\s*(?:[(<:={]|$)`)
}

// braceEnd returns the 1-based end line of a block starting at idx: the line
// closing the first '{' opened at or after idx, or the first ';'-terminated line.
func braceEnd(lines []string, idx int) int {
	depth := 0
	opened := false
	for j := idx; j < len(lines); j++ {
		inStr := byte(0)
		line := lines[j]
		for i := 0; i < len(line); i++ {
			c := line[i]
			if inStr != 0 {
				if c == '\\' {
					i++
				} else if c == inStr {
					inStr = 0
				}
				continue
			}
			switch c {
			case '"', '\'', '`':
				inStr = c
			case '/':
				if i+1 < len(line) && line[i+1] == '/' {
					i = len(line)
				}
			case '{':
				depth++
				opened = true
			case '}':
				depth--
				if opened && depth == 0 {
					return j + 1
				}
			case ';':
				if !opened && depth == 0 {
					return j + 1
				}
			}
		}
		if !opened && j-idx > 8 {
			return idx + 1
		}
	}
	return len(lines)
}

func (b braceLocator) definitions(src []byte, lines []string, sym string, constOnly bool) []defSpan {
	name := sym
	if i := strings.LastIndex(sym, "."); i >= 0 {
		name = sym[i+1:]
	}
	re := braceDeclRe(name)
	var out []defSpan
	for i, line := range lines {
		if !re.MatchString(line) {
			continue
		}
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "//") || strings.HasPrefix(t, "return ") {
			continue
		}
		isConst := regexp.MustCompile(`\b(const|static final|final|let|var)\b`).MatchString(line)
		if constOnly && !isConst {
			continue
		}
		kind := "block"
		if isConst {
			kind = "const"
		}
		out = append(out, defSpan{Name: name, Kind: kind, Start: i + 1, End: braceEnd(lines, i)})
	}
	return out
}

var braceFuncHeaderRe = regexp.MustCompile(`^\s*(?:` + braceDeclWords + `\b[^;]*?)?\b([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*$`)

func (b braceLocator) enclosing(src []byte, lines []string) []defSpan {
	var out []defSpan
	for i, line := range lines {
		m := braceFuncHeaderRe.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		switch m[1] {
		case "if", "for", "while", "switch", "catch", "return", "else":
			continue
		}
		end := braceEnd(lines, i)
		if end > i+1 {
			out = append(out, defSpan{Name: m[1], Kind: "block", Start: i + 1, End: end})
		}
	}
	return out
}

func (b braceLocator) callSites(src []byte, lines []string, sym string) []callSite {
	name := sym
	if i := strings.LastIndex(sym, "."); i >= 0 {
		name = sym[i+1:]
	}
	re := regexp.MustCompile(`(^|[^A-Za-z0-9_])` + regexp.QuoteMeta(name) + `\s*\(`)
	decl := braceDeclRe(name)
	var out []callSite
	for i, line := range lines {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "//") || !re.MatchString(line) {
			continue
		}
		if decl.MatchString(line) && !strings.Contains(t, "=") && !strings.HasPrefix(t, "return") {
			continue
		}
		out = append(out, callSite{Line: i + 1})
	}
	return out
}

// innermost returns the smallest span containing line.
func innermost(spans []defSpan, line int) (defSpan, bool) {
	best := defSpan{}
	found := false
	for _, s := range spans {
		if !s.contains(line) {
			continue
		}
		if !found || s.End-s.Start < best.End-best.Start {
			best, found = s, true
		}
	}
	return best, found
}
