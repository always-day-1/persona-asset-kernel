package repokernel

import (
	"bytes"
	"context"
	"errors"
	"go/ast"
	"go/parser"
	"go/printer"
	"go/token"
	"sort"
	"strings"
)

const (
	maxOutlineFiles   = 32
	maxOutlineBytes   = 2 << 20
	maxOutlineSymbols = 512
	maxOutlineCalls   = 32
	maxSignatureChars = 200
)

// OutlineRequest names files whose structure is returned.
type OutlineRequest struct {
	Worktree string   `json:"worktree"`
	Paths    []string `json:"paths"`
}

// OutlineSymbol is the structure of one definition: name, kind, line anchors
// and, for Go, its signature and callee names. Bodies, values and comments
// are never included.
type OutlineSymbol struct {
	Name      string   `json:"name"`
	Kind      string   `json:"kind"`
	StartLine int      `json:"start_line"`
	EndLine   int      `json:"end_line"`
	Signature string   `json:"signature,omitempty"`
	Calls     []string `json:"calls,omitempty"`
}

type OutlineFile struct {
	Path      string          `json:"path"`
	Language  string          `json:"language"`
	Symbols   []OutlineSymbol `json:"symbols"`
	Truncated bool            `json:"truncated,omitempty"`
}

type OutlineResult struct {
	Files []OutlineFile `json:"files"`
}

// Outline is a 0-LLM primitive returning symbol structure for L1 planning
// and assertion registration (e.g. symbol_changed) without source text.
func (k *Kernel) Outline(ctx context.Context, req OutlineRequest) (OutlineResult, error) {
	if len(req.Paths) == 0 || len(req.Paths) > maxOutlineFiles {
		return OutlineResult{}, errors.New("paths must list 1..32 files")
	}
	root, err := k.authorizedRepo(ctx, req.Worktree)
	if err != nil {
		return OutlineResult{}, err
	}
	unlock := k.lockWorktree(root)
	defer unlock()
	out := OutlineResult{Files: []OutlineFile{}}
	for _, raw := range req.Paths {
		rel := normalizeRelPath(raw)
		if rel == "" || rel != raw {
			return OutlineResult{}, errScope
		}
		state, err := readObject(root, rel, maxOutlineBytes)
		if err != nil {
			return OutlineResult{}, errScope
		}
		lang, locator := languageOf(rel)
		file := OutlineFile{Path: rel, Language: lang, Symbols: []OutlineSymbol{}}
		if locator != nil {
			file.Symbols = outlineSymbols(lang, locator, state.data)
		}
		if len(file.Symbols) > maxOutlineSymbols {
			file.Symbols, file.Truncated = file.Symbols[:maxOutlineSymbols], true
		}
		out.Files = append(out.Files, file)
	}
	return out, nil
}

func outlineSymbols(lang string, locator langLocator, src []byte) []OutlineSymbol {
	if lang == "go" {
		if symbols, ok := goOutline(src); ok {
			return symbols
		}
	}
	lines := strings.Split(string(src), "\n")
	var out []OutlineSymbol
	for _, d := range locator.enclosing(src, lines) {
		out = append(out, OutlineSymbol{Name: d.Name, Kind: d.Kind, StartLine: d.Start, EndLine: d.End})
	}
	return out
}

func goOutline(src []byte) ([]OutlineSymbol, bool) {
	fset := token.NewFileSet()
	f, err := parser.ParseFile(fset, "", src, parser.SkipObjectResolution)
	if err != nil {
		return nil, false
	}
	span := func(n ast.Node) (int, int) { return fset.Position(n.Pos()).Line, fset.Position(n.End()).Line }
	var out []OutlineSymbol
	for _, decl := range f.Decls {
		switch d := decl.(type) {
		case *ast.FuncDecl:
			sym := OutlineSymbol{Name: d.Name.Name, Kind: "func"}
			if rt := recvTypeName(d); rt != "" {
				sym.Name, sym.Kind = rt+"."+d.Name.Name, "method"
			}
			sym.StartLine, sym.EndLine = span(d)
			sym.Signature = goSignature(fset, d)
			sym.Calls = goCalls(d.Body)
			out = append(out, sym)
		case *ast.GenDecl:
			for _, spec := range d.Specs {
				switch s := spec.(type) {
				case *ast.TypeSpec:
					kind := "type"
					switch s.Type.(type) {
					case *ast.StructType:
						kind = "struct"
					case *ast.InterfaceType:
						kind = "interface"
					}
					start, end := span(s)
					out = append(out, OutlineSymbol{Name: s.Name.Name, Kind: kind, StartLine: start, EndLine: end})
				case *ast.ValueSpec:
					// Names only: values and types of constants stay in-domain.
					start, end := span(s)
					for _, n := range s.Names {
						if n.Name != "_" {
							out = append(out, OutlineSymbol{Name: n.Name, Kind: d.Tok.String(), StartLine: start, EndLine: end})
						}
					}
				}
			}
		}
	}
	return out, true
}

// goSignature renders the receiver, name, parameters and results without the
// func keyword or body. Signatures that would carry literal types are
// dropped rather than shortened.
func goSignature(fset *token.FileSet, d *ast.FuncDecl) string {
	var buf bytes.Buffer
	if d.Recv != nil && len(d.Recv.List) == 1 {
		recv := d.Recv.List[0]
		buf.WriteByte('(')
		if len(recv.Names) == 1 {
			buf.WriteString(recv.Names[0].Name + " ")
		}
		if err := printer.Fprint(&buf, fset, recv.Type); err != nil {
			return ""
		}
		buf.WriteString(") ")
	}
	buf.WriteString(d.Name.Name)
	var typ bytes.Buffer
	if err := printer.Fprint(&typ, fset, d.Type); err != nil {
		return ""
	}
	buf.WriteString(strings.TrimPrefix(typ.String(), "func"))
	sig := strings.ReplaceAll(buf.String(), "interface{}", "any")
	if len(sig) > maxSignatureChars || strings.ContainsAny(sig, "{};\n\"`") {
		return ""
	}
	return sig
}

func goCalls(body *ast.BlockStmt) []string {
	if body == nil {
		return nil
	}
	seen := map[string]bool{}
	ast.Inspect(body, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		switch fn := call.Fun.(type) {
		case *ast.Ident:
			seen[fn.Name] = true
		case *ast.SelectorExpr:
			if x, ok := fn.X.(*ast.Ident); ok {
				seen[x.Name+"."+fn.Sel.Name] = true
			} else {
				seen[fn.Sel.Name] = true
			}
		}
		return true
	})
	calls := make([]string, 0, len(seen))
	for name := range seen {
		calls = append(calls, name)
	}
	sort.Strings(calls)
	if len(calls) > maxOutlineCalls {
		calls = calls[:maxOutlineCalls]
	}
	return calls
}
