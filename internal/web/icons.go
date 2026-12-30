package web

import (
	_ "embed"
	"html/template"
	"strings"
)

//go:embed icons.txt
var iconList string

// iconNames has the symbol of assets/icons.svg for the start of a label.
var iconNames = func() map[string]string {
	all := map[string]string{}
	for line := range strings.Lines(iconList) {
		if label, name, ok := strings.Cut(strings.TrimSpace(line), " = "); ok {
			all[label] = name
		}
	}
	return all
}()

// icon draws a symbol of assets/icons.svg. It only decorates: words beside it, or a name, say the same.
func icon(name string) HTML {
	if name == "" {
		return ""
	}
	return HTML(`<svg class="icon" aria-hidden="true"><use href="` + template.HTMLEscapeString(asset("icons.svg")+"#"+name) + `"/></svg>`)
}

// iconOf gives the icon that fits a label: "Delete storage" has the one of "Delete".
func iconOf(label string) HTML {
	for words := label; words != ""; {
		if name := iconNames[words]; name != "" {
			return icon(name)
		}
		words = words[:max(0, strings.LastIndexByte(words, ' '))]
	}
	return ""
}

// place names for the icon of a link to a record.
func iconAt(url string) HTML {
	for _, v := range [][2]string{{"/server/", "server"}, {"/project/", "folder"}, {"/source/", "git-branch"}, {"/destination/", "network"}, {"/storages/", "archive"},
		{"/shared-variables/", "braces"}, {"/security/cloud-tokens", "cloud"}, {"/security/private-key", "key-round"}, {"/security/", "plug-zap"}} {
		if strings.HasPrefix(url, v[0]) {
			if v[1] == "folder" && strings.Contains(url, "/environment/") {
				return icon("layers")
			}
			return icon(v[1])
		}
	}
	return ""
}

var stateIcons = map[string]string{"ok": "circle-check", "bad": "circle-x", "warn": "triangle-alert", "busy": "loader-circle"}

// Icon is the sign of the state. A badge without a kind has one only when something is stopped.
func (b Badge) Icon() HTML {
	if name := stateIcons[b.Kind]; name != "" {
		return icon(name)
	}
	if strings.HasPrefix(b.Label, "Stopped") || strings.HasPrefix(b.Label, "Exited") {
		return icon("circle-stop")
	}
	return ""
}

// Short is what people need to know. The details stay in the title of the badge.
func (b Badge) Short() string {
	switch b.Label {
	case "Running (healthy)", "Running (unknown)":
		return "Running"
	case "Running (unhealthy)":
		return "Unhealthy"
	}
	return b.Label
}

func (b Badge) Hint() string {
	switch {
	case b.Label == "Running (unknown)":
		return "Running (unknown): it has no health check"
	case b.Short() != b.Label:
		return b.Label
	}
	return ""
}

func (a Alert) Icon() HTML {
	return icon(map[string]string{"ok": "circle-check", "warn": "triangle-alert", "bad": "circle-x"}[a.Kind])
}
