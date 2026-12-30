package compose

import (
	"reflect"
	"strings"

	"go.yaml.in/yaml/v3"

	"jangada/internal/doc"
)

// Use YAML tokens so that a hash inside a secret or a block scalar never
// becomes a publicly visible comment.
func environmentComments(raw string) map[string]string {
	if !strings.Contains(raw, "#") {
		return nil
	}
	var root yaml.Node
	if yaml.Unmarshal([]byte(raw), &root) != nil {
		return nil
	}
	comments := map[string]string{}
	var walk func(*yaml.Node)
	walk = func(n *yaml.Node) {
		for i, node := range n.Content {
			if n.Kind != yaml.MappingNode || i%2 != 0 || node.Value != "environment" {
				walk(node)
				continue
			}
			block := n.Content[i+1]
			for j, v := range block.Content {
				key := v.Value
				switch block.Kind {
				case yaml.MappingNode:
					if j%2 == 0 {
						continue
					}
					key = block.Content[j-1].Value
				case yaml.SequenceNode:
					key, _, _ = strings.Cut(key, "=")
				default:
					continue
				}
				if c := strings.TrimSpace(strings.TrimPrefix(v.LineComment, "#")); c != "" {
					comments[strings.TrimSpace(key)] = c
				}
			}
		}
	}
	walk(&root)
	return comments
}

// Strip only the lines of managed mount fields. A flow mapping, anchor or
// unusual indentation may make this ambiguous, so verify against the clean tree.
func cleanSource(raw string, clean *doc.Map) string {
	lines := strings.SplitAfter(raw, "\n")
	var out strings.Builder
	skip := -1
	for _, line := range lines {
		body := strings.TrimLeft(line, " ")
		indent := len(line) - len(body)
		if skip >= 0 && (indent > skip || strings.TrimSpace(body) == "") {
			continue
		}
		skip = -1
		key, _, ok := strings.Cut(body, ":")
		if ok {
			switch strings.Trim(strings.TrimSpace(key), "'\"") {
			case "content", "isDirectory", "is_directory":
				skip = indent
				continue
			}
		}
		out.WriteString(line)
	}
	if parsed, err := doc.ParseMap(out.String()); err == nil && reflect.DeepEqual(parsed, clean) {
		return out.String()
	}
	return doc.Dump(clean, 10, 2)
}
