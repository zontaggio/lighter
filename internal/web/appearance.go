package web

import (
	"cmp"
	"fmt"
	"html/template"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/zontaggio/lighter/internal/api"
	"github.com/zontaggio/lighter/internal/app"
)

var preferences = []Field{
	{Name: "look", Label: "Theme", Type: "looks", Options: []Option{
		{Value: "harbor", Label: "Harbor", Note: "Sea and coral"},
		{Value: "lighthouse", Label: "Lighthouse", Note: "Black, white, and one light"},
		{Value: "sand", Label: "Sand", Note: "Warm like paper"},
		{Value: "mangrove", Label: "Mangrove", Note: "Quiet green"},
		{Value: "bougainvillea", Label: "Bougainvillea", Note: "Pink in bloom"},
		{Value: "dusk", Label: "Dusk", Note: "Violet at dusk"},
		{Value: "abyss", Label: "Abyss", Note: "Deep blue, black at night"}}},
	{Name: "theme", Label: "Light or dark", Options: []Option{{Value: "system", Label: "System"}, {Value: "light", Label: "Light"}, {Value: "dark", Label: "Dark"}, {Value: "custom", Label: "Custom"}}},
	{Name: "console", Label: "Console theme", Options: []Option{{Value: "default", Label: "Of the theme"}, {Value: "light", Label: "Light"}, {Value: "nord", Label: "Nord"}, {Value: "dracula", Label: "Dracula"}}},
	{Name: "scale", Label: "UI scale", Options: []Option{{Value: "100", Label: "100%"}, {Value: "90", Label: "90%"}, {Value: "80", Label: "80%"}}},
	{Name: "width", Label: "Page width", Options: []Option{{Value: "centered", Label: "Centered"}, {Value: "full", Label: "Full width"}}},
	{Name: "navigation", Label: "Navigation style", Options: []Option{{Value: "default", Label: "Default"}, {Value: "floating", Label: "Floating"}}},
	{Name: "items", Label: "Style", Options: []Option{{Value: "flat", Label: "Flat"}, {Value: "3d", Label: "3D"}}},
	{Name: "times", Label: "Chart times", Options: []Option{{Value: "local", Label: "Your time"}, {Value: "utc", Label: "Your time and UTC"}}},
}
var palette = []string{"sidebar", "selected", "accent", "background"}
var presets = []Option{
	{Value: "#1a0f2d,#1c1c1c,#6b16ed,#0a0a0a", Label: "Coolify"},
	{Value: "#0f172a,#2e4a7d,#f2458f,#1a2338", Label: "Midnight"},
	{Value: "#12342b,#2c6e57,#f4b860,#1b2a25", Label: "Forest"},
	{Value: "#3b1410,#8f2d1f,#ffb86b,#241816", Label: "Ember"},
	{Value: "#2b3038,#4a5361,#6cc4f5,#353b45", Label: "Slate"},
	{Value: "#2e3440,#4c566a,#88c0d0,#3b4252", Label: "Nord"},
	{Value: "#21222c,#44475a,#bd93f9,#282a36", Label: "Dracula"},
	{Value: "#010409,#21262d,#2f81f7,#0d1117", Label: "GitHub Dark"},
	{Value: "#3f0e40,#1164a3,#1164a3,#ffffff", Label: "Aubergine"},
	{Value: "#f6f8fa,#dde4ec,#0969da,#ffffff", Label: "GitHub Light"},
	{Value: "#ebe6da,#d9d1bf,#c2410c,#f7f4ec", Label: "Paper"},
	{Value: "#fde8f1,#f9c4dc,#d61f69,#fff7fa", Label: "Blossom"},
}
var hexColor = regexp.MustCompile("^#[a-fA-F0-9]{6}$")

func appearance(c *api.Ctx) map[string]string {
	values := map[string]string{}
	for _, f := range preferences {
		values[f.Name] = f.Options[0].Value
		if cookie, err := c.R.Cookie(f.Name); err == nil && slices.ContainsFunc(f.Options, func(o Option) bool { return o.Value == cookie.Value }) {
			values[f.Name] = cookie.Value
		}
	}
	for i, v := range strings.Split(presets[0].Value, ",") {
		k := palette[i]
		values[k] = v
		if cookie, err := c.R.Cookie(k); err == nil && hexColor.MatchString(cookie.Value) {
			values[k] = cookie.Value
		}
	}
	return values
}

// Only validated hex colors reach the style attribute.
func customStyle(values map[string]string) template.CSS {
	if values["theme"] != "custom" {
		return ""
	}
	dark := func(color string) bool {
		v, _ := strconv.ParseInt(color[1:], 16, 64)
		return (v>>16)*299+(v>>8&255)*587+(v&255)*114 < 145000
	}
	ink := func(color string) string {
		if dark(color) {
			return "#fff"
		}
		return "#18181b"
	}
	scheme := "light"
	if dark(values["background"]) {
		scheme = "dark"
	}
	return template.CSS(fmt.Sprintf("--link:color-mix(in srgb,var(--accent) 55%%,var(--text));color-scheme:%s;--bg:%s;--side:%s;--side-text:%s;--selected:%s;--selected-text:%s;--accent:%s;--main:%s;--main-text:%s", scheme, values["background"], values["sidebar"], ink(values["sidebar"]), values["selected"], ink(values["selected"]), values["accent"], values["accent"], ink(values["accent"])))
}

func profileTabs(c *api.Ctx) []Link {
	return []Link{{"Profile", "/profile", c.R.URL.Path == "/profile"}, {"Appearance", "/profile/appearance", c.R.URL.Path == "/profile/appearance"}}
}
func (s *Server) appearancePage(c *api.Ctx) *Page {
	values := appearance(c)
	f := Form{Action: "PATCH /ui/profile/appearance", Auto: true}
	for _, field := range preferences {
		field.Type, field.Value = cmp.Or(field.Type, "choice"), values[field.Name]
		if field.Name == "look" && values["theme"] == "custom" {
			field.Value = "" // a person's own colors are in place of the theme
		}
		f.Fields = append(f.Fields, field)
	}
	code := []string{}
	for _, k := range palette {
		code = append(code, values[k])
		f.Fields = append(f.Fields, Field{Name: k, Label: headline(k), Type: "color", Value: values[k], When: "theme=custom"})
	}
	f.Fields = append(f.Fields, Field{Name: "preset", Label: "Presets", Type: "select", Options: append([]Option{{Label: "Choose a preset"}}, presets...), When: "theme=custom"}, Field{Name: "share", Label: "Share code", Value: strings.Join(code, ","), When: "theme=custom"})
	return &Page{Title: "Appearance", Tabs: profileTabs(c), Body: []any{f}}
}
func (s *Server) saveAppearance(c *api.Ctx) (int, any) {
	values := appearance(c)
	for _, f := range preferences {
		if !c.Has(f.Name) {
			continue
		}
		if !slices.ContainsFunc(f.Options, func(o Option) bool { return o.Value == c.Str(f.Name) }) {
			panic(app.Invalid(f.Name, "The selected value is invalid."))
		}
		values[f.Name] = c.Str(f.Name)
	}
	if c.Has("look") && !c.Has("theme") && values["theme"] == "custom" {
		values["theme"] = "system"
	}
	if c.Filled("share") || c.Filled("preset") {
		code := c.Str("share")
		if c.Filled("preset") {
			code = c.Str("preset")
		}
		colors := strings.Fields(strings.ReplaceAll(code, ",", " "))
		if len(colors) != 4 {
			panic(app.Invalid("share", "Enter four hex colors, separated by commas."))
		}
		for i, k := range palette {
			c.In[k] = colors[i]
		}
		values["theme"] = "custom"
		if c.Str("preset") == presets[0].Value {
			values["theme"] = "dark"
		}
	}
	for _, k := range palette {
		if c.Has(k) {
			if !hexColor.MatchString(c.Str(k)) {
				panic(app.Invalid(k, "Enter a hex color."))
			}
			values[k] = c.Str(k)
		}
	}
	for k, v := range values {
		http.SetCookie(c.W, &http.Cookie{Name: k, Value: v, Path: "/", MaxAge: 31536000, SameSite: http.SameSiteLaxMode, Secure: app.Secure(c.R)})
	}
	return 200, body{}
}
