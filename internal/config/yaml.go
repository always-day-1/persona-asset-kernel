package config

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// ParseYAMLToMap parses a JSON document or a clean subset of YAML (nested maps,
// string/number/bool scalars, block lists of scalars, inline empty []/{}, comments)
// into a generic map[string]any without external dependencies.
func ParseYAMLToMap(data []byte) (map[string]any, error) {
	trimmed := strings.TrimSpace(string(data))
	if trimmed == "" {
		return map[string]any{}, nil
	}
	if strings.HasPrefix(trimmed, "{") {
		var out map[string]any
		if err := json.Unmarshal([]byte(trimmed), &out); err != nil {
			return nil, fmt.Errorf("parse json config: %w", err)
		}
		if err := checkJSONDuplicates(json.NewDecoder(strings.NewReader(trimmed))); err != nil {
			return nil, fmt.Errorf("parse json config: %w", err)
		}
		return expandConfigEnv(out), nil
	}

	rawLines := strings.Split(strings.ReplaceAll(string(data), "\r\n", "\n"), "\n")
	type lineItem struct {
		num    int
		indent int
		text   string
	}
	var lines []lineItem
	for idx, raw := range rawLines {
		cleaned := stripYAMLComment(raw)
		if strings.TrimSpace(cleaned) == "" {
			continue
		}
		indent := countLeadingSpaces(cleaned)
		if strings.HasPrefix(cleaned[indent:], "\t") {
			return nil, fmt.Errorf("yaml line %d: tabs are not supported for indentation", idx+1)
		}
		lines = append(lines, lineItem{
			num:    idx + 1,
			indent: indent,
			text:   strings.TrimSpace(cleaned),
		})
	}
	if len(lines) == 0 {
		return map[string]any{}, nil
	}

	var parseBlock func(pos int, expectedIndent int) (any, int, error)
	parseBlock = func(pos int, expectedIndent int) (any, int, error) {
		if pos >= len(lines) {
			return map[string]any{}, pos, nil
		}
		if strings.HasPrefix(lines[pos].text, "- ") || lines[pos].text == "-" {
			var list []any
			for pos < len(lines) && lines[pos].indent == expectedIndent {
				txt := lines[pos].text
				if txt == "-" {
					pos++
					if pos < len(lines) && lines[pos].indent > expectedIndent {
						child, nextPos, err := parseBlock(pos, lines[pos].indent)
						if err != nil {
							return nil, pos, err
						}
						list = append(list, child)
						pos = nextPos
					} else {
						list = append(list, nil)
					}
					continue
				}
				if !strings.HasPrefix(txt, "- ") {
					break
				}
				rest := strings.TrimSpace(txt[2:])
				pos++
				list = append(list, parseYAMLScalar(rest))
			}
			return list, pos, nil
		}

		obj := map[string]any{}
		for pos < len(lines) && lines[pos].indent == expectedIndent {
			txt := lines[pos].text
			lineNum := lines[pos].num
			colon := findKeyColon(txt)
			if colon < 0 {
				return nil, pos, fmt.Errorf("yaml line %d: expected key: value, got %q", lineNum, txt)
			}
			key := strings.TrimSpace(txt[:colon])
			key = unquoteYAML(key)
			if _, exists := obj[key]; exists {
				return nil, pos, fmt.Errorf("yaml line %d: duplicate key %q", lineNum, key)
			}
			valStr := strings.TrimSpace(txt[colon+1:])
			pos++
			if valStr == "" {
				if pos < len(lines) && lines[pos].indent > expectedIndent {
					child, nextPos, err := parseBlock(pos, lines[pos].indent)
					if err != nil {
						return nil, pos, err
					}
					obj[key] = child
					pos = nextPos
				} else {
					obj[key] = map[string]any{}
				}
				continue
			}
			if valStr == "[]" {
				obj[key] = []any{}
				continue
			}
			if valStr == "{}" {
				obj[key] = map[string]any{}
				continue
			}
			if strings.HasPrefix(valStr, "[") && strings.HasSuffix(valStr, "]") {
				inner := strings.TrimSpace(valStr[1 : len(valStr)-1])
				if inner == "" {
					obj[key] = []any{}
				} else {
					parts := splitInlineList(inner)
					arr := make([]any, 0, len(parts))
					for _, p := range parts {
						arr = append(arr, parseYAMLScalar(strings.TrimSpace(p)))
					}
					obj[key] = arr
				}
				continue
			}
			obj[key] = parseYAMLScalar(valStr)
		}
		return obj, pos, nil
	}

	root, next, err := parseBlock(0, lines[0].indent)
	if err != nil {
		return nil, err
	}
	if next != len(lines) {
		return nil, fmt.Errorf("yaml line %d: unexpected indentation or list item", lines[next].num)
	}
	m, ok := root.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("yaml root must be a mapping")
	}
	return expandConfigEnv(m), nil
}

func checkJSONDuplicates(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	keys := make(map[string]bool)
	for decoder.More() {
		if delim == '{' {
			key, err := decoder.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok || keys[name] {
				return fmt.Errorf("invalid or duplicate key %q", name)
			}
			keys[name] = true
		}
		if err := checkJSONDuplicates(decoder); err != nil {
			return err
		}
	}
	_, err = decoder.Token()
	return err
}

func stripYAMLComment(line string) string {
	inSingle := false
	inDouble := false
	escaped := false
	for i := 0; i < len(line); i++ {
		ch := line[i]
		if escaped {
			escaped = false
			continue
		}
		if inDouble && ch == '\\' {
			escaped = true
			continue
		}
		if !inDouble && ch == '\'' {
			inSingle = !inSingle
			continue
		}
		if !inSingle && ch == '"' {
			inDouble = !inDouble
			continue
		}
		if !inSingle && !inDouble && ch == '#' {
			if i == 0 || line[i-1] == ' ' || line[i-1] == '\t' {
				return line[:i]
			}
		}
	}
	return line
}

func countLeadingSpaces(s string) int {
	n := 0
	for n < len(s) && s[n] == ' ' {
		n++
	}
	return n
}

func findKeyColon(s string) int {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\'':
			if !inDouble {
				inSingle = !inSingle
			}
		case '"':
			if !inSingle {
				inDouble = !inDouble
			}
		case ':':
			if !inSingle && !inDouble {
				if i+1 == len(s) || s[i+1] == ' ' || s[i+1] == '\t' {
					return i
				}
			}
		}
	}
	return -1
}

func splitInlineList(s string) []string {
	var parts []string
	var cur strings.Builder
	inSingle, inDouble := false, false
	for i := 0; i < len(s); i++ {
		ch := s[i]
		if ch == '\'' && !inDouble {
			inSingle = !inSingle
		} else if ch == '"' && !inSingle {
			inDouble = !inDouble
		} else if ch == ',' && !inSingle && !inDouble {
			parts = append(parts, cur.String())
			cur.Reset()
			continue
		}
		cur.WriteByte(ch)
	}
	if cur.Len() > 0 {
		parts = append(parts, cur.String())
	}
	return parts
}

func unquoteYAML(s string) string {
	if len(s) >= 2 {
		if s[0] == '"' && s[len(s)-1] == '"' {
			if u, err := strconv.Unquote(s); err == nil {
				return u
			}
			return s[1 : len(s)-1]
		}
		if s[0] == '\'' && s[len(s)-1] == '\'' {
			return strings.ReplaceAll(s[1:len(s)-1], "''", "'")
		}
	}
	return s
}

func parseYAMLScalar(s string) any {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && ((s[0] == '"' && s[len(s)-1] == '"') || (s[0] == '\'' && s[len(s)-1] == '\'')) {
		return unquoteYAML(s)
	}
	switch strings.ToLower(s) {
	case "true":
		return true
	case "false":
		return false
	case "null", "~":
		return nil
	}
	if i, err := strconv.ParseInt(s, 10, 64); err == nil {
		return i
	}
	if f, err := strconv.ParseFloat(s, 64); err == nil {
		return f
	}
	return s
}

func expandConfigEnv(m map[string]any) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if k == "gates" {
			out[k] = v
			continue
		}
		out[k] = expandEnvValue(v)
	}
	return out
}

func expandEnvValue(v any) any {
	switch tv := v.(type) {
	case string:
		return os.Expand(tv, func(key string) string {
			if val, ok := os.LookupEnv(key); ok {
				return val
			}
			return "${" + key + "}"
		})
	case map[string]any:
		out := make(map[string]any, len(tv))
		for key, value := range tv {
			out[key] = expandEnvValue(value)
		}
		return out
	case []any:
		out := make([]any, len(tv))
		for i, item := range tv {
			out[i] = expandEnvValue(item)
		}
		return out
	default:
		return v
	}
}
