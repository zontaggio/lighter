package compose

import (
	"reflect"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/zontaggio/jangada/internal/doc"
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
				key, comment := v.Value, v.LineComment
				switch block.Kind {
				case yaml.MappingNode:
					if j%2 == 0 {
						continue
					}
					key = block.Content[j-1].Value
					if v.Tag == "!!null" && comment == "" {
						comment = block.Content[j-1].LineComment
					}
				case yaml.SequenceNode:
					key, _, _ = strings.Cut(key, "=")
				default:
					continue
				}
				if c := strings.TrimSpace(strings.TrimPrefix(comment, "#")); c != "" {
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
	var root yaml.Node
	if yaml.Unmarshal([]byte(raw), &root) != nil || len(root.Content) == 0 {
		return doc.Dump(clean, 10, 2)
	}
	child := func(n *yaml.Node, key string) *yaml.Node {
		if n.Kind == yaml.MappingNode {
			for i := 0; i < len(n.Content); i += 2 {
				if n.Content[i].Value == key {
					return n.Content[i+1]
				}
			}
		}
		return &yaml.Node{}
	}
	remove := map[int]bool{}
	for i, service := range child(root.Content[0], "services").Content {
		if i%2 == 0 {
			continue
		}
		for _, volume := range child(service, "volumes").Content {
			if volume.Kind != yaml.MappingNode {
				continue
			}
			for j := len(volume.Content) - 2; j >= 0; j -= 2 {
				key := volume.Content[j]
				switch key.Value {
				case "content", "isDirectory", "is_directory":
					if volume.Style&yaml.FlowStyle == 0 {
						remove[key.Line] = true
					}
					volume.Content = append(volume.Content[:j], volume.Content[j+2:]...)
				}
			}
		}
	}
	lines := strings.SplitAfter(raw, "\n")
	var out strings.Builder
	skip := -1
	for i, line := range lines {
		body := strings.TrimLeft(line, " ")
		indent := len(line) - len(body)
		if skip >= 0 && (indent > skip || strings.TrimSpace(body) == "") {
			continue
		}
		skip = -1
		if remove[i+1] {
			skip = indent
			continue
		}
		out.WriteString(line)
	}
	if parsed, err := doc.ParseMap(out.String()); err == nil && reflect.DeepEqual(parsed, clean) {
		return out.String()
	}
	if encoded, err := yaml.Marshal(&root); err == nil {
		if parsed, err := doc.ParseMap(string(encoded)); err == nil && reflect.DeepEqual(parsed, clean) {
			return string(encoded)
		}
	}
	return doc.Dump(clean, 10, 2)
}
