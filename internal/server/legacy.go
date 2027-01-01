package server

import (
	"reflect"
	"strings"

	"github.com/zontaggio/lighter/internal/doc"
	"go.yaml.in/yaml/v3"
)

// LegacyDashboard removes only the old generated Traefik router. Edit the
// original lines so comments, compose tags and other services survive intact.
func LegacyDashboard(config string) string {
	const api = "traefik.http.routers.traefik.service=api@internal"
	if !strings.Contains(config, api) {
		return config
	}
	expected, err := doc.ParseMap(config)
	if err != nil {
		return config
	}
	service := expected.Map("services").Map("traefik")
	if service == nil {
		return config
	}
	var root yaml.Node
	if yaml.Unmarshal([]byte(config), &root) != nil || len(root.Content) != 1 {
		return config
	}
	child := func(n *yaml.Node, key string) *yaml.Node {
		if n == nil || n.Kind != yaml.MappingNode {
			return nil
		}
		for i := 0; i+1 < len(n.Content); i += 2 {
			if n.Content[i].Value == key {
				return n.Content[i+1]
			}
		}
		return nil
	}
	node := child(child(root.Content[0], "services"), "traefik")
	lines := strings.SplitAfter(config, "\n")
	for _, deploy := range []bool{false, true} {
		block, n := service, node
		if deploy {
			block, n = service.Map("deploy"), child(node, "deploy")
		}
		labels := child(n, "labels")
		if block == nil || labels == nil || labels.Kind != yaml.SequenceNode || labels.Style&yaml.FlowStyle != 0 {
			continue
		}
		found, custom := false, false
		var next []any
		for _, label := range labels.Content {
			if label.Kind != yaml.ScalarNode || label.ShortTag() != "!!str" {
				custom = true
				break
			}
			switch label.Value {
			case api:
				found = true
			case "traefik.http.routers.traefik.entrypoints=http", "traefik.http.services.traefik.loadbalancer.server.port=8080":
			case "traefik.enable=true":
				next = append(next, "traefik.enable=false")
			default:
				if strings.HasPrefix(label.Value, "traefik.") {
					custom = true
				}
				next = append(next, label.Value)
			}
		}
		if !found || custom {
			continue
		}
		block.Set("labels", next)
		for _, label := range labels.Content {
			if !strings.HasPrefix(label.Value, "traefik.") {
				continue
			}
			index := label.Line - 1
			if index < 0 || index >= len(lines) || strings.Trim(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(lines[index]), "-")), "\"'") != label.Value {
				return config
			}
			if label.Value == "traefik.enable=true" {
				lines[index] = strings.Replace(lines[index], label.Value, "traefik.enable=false", 1)
			} else {
				lines[index] = ""
			}
		}
	}
	fixed := strings.Join(lines, "")
	if parsed, err := doc.ParseMap(fixed); err != nil || !reflect.DeepEqual(expected, parsed) {
		return config
	}
	return fixed
}
