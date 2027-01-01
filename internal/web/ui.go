package web

import (
	"bytes"
	"cmp"
	"embed"
	"encoding/json"
	"fmt"
	"html/template"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/zontaggio/lighter/internal/store"
)

// A page is data: a title, and parts such as forms and tables. The templates in ui.html give each part its look, so all
// pages look and work alike. Forms and buttons send JSON to the API with the session of the user.

type Page struct {
	Title   string
	Heading string // when it differs from the title
	Logo    HTML   // beside the heading
	Note    any    // under the heading
	Crumbs  []Link
	Tabs    []Link // pages of the same record
	Side    []Link // pages of the open tab
	Actions []any  // buttons beside the heading
	Body    []any
	Coast   bool // wide login illustration
	Plain   bool // without the navigation: login and setup pages
	Refresh int  // seconds between refreshes while visible
	Live    bool // loads itself again when something of the team changes
}

type Link struct {
	Label, URL string
	Active     bool
}

// HTML is markup that this program wrote.
type HTML = template.HTML

type Text string

type Empty struct {
	Scene string
	Body  []any
}

// Section groups parts under a heading.
type Section struct {
	Title string
	Tools any // beside the title
	Note  any
	Body  []any
	Kind  string // "danger" for actions that delete
}

// Form sends its fields to Action, such as "PATCH /projects/{uuid}": a path of the API, or below /ui one that only the
// interface has.
type Form struct {
	Upload      string // optional endpoint for chunked uploads before submission
	Title, Note string
	Action      string
	Fields      []any
	Submit      string // "Save" when it is empty
	Locked      bool   // the user may only read the values
	Done        string // the message after success
	Then        string // the page to open; {uuid} comes from the answer. "" loads this page again, "-" does nothing
	Pick        string // the field of the page that gets the new record as its value
	All         bool   // send unchanged fields too; a form that makes a record always does
	Auto        bool   // send each change at once
	OnOpen      bool   // submit once on initial page load
	Extra       map[string]any
}

type Field struct {
	ID          string
	Autofocus   bool
	Name, Label string
	Type        string // text (default), password, email, number, area, code, check, select (one of a list), list (some of a list), many (checkboxes), abilities, choice (one of a few), looks (one of the themes), hidden, file
	Value       any
	Options     []Option
	Suggestions []string
	Browse      string
	Help        string
	Placeholder string
	Required    bool
	Disabled    bool
	ReadOnly    bool
	Base64      bool   // encode code fields for APIs that accept base64
	Complete    string // autocomplete
	Max         int
	Mode        string // inputmode
	Check       string // endpoint for live validation
	Submits     int    // the form is sent when the value has this length
	When        string // "field=value": only visible while the other field of the form has the value
}

type Option struct {
	Value, Label string
	Note         string
	Header       bool
}

// Query is a form of filters: a change opens the page with them in its address.
type Query struct{ Fields []any }

// Fold hides fields that few need.
type Fold struct {
	Label  string
	Fields []any
}

type Button struct {
	Logo    HTML
	Image   string
	Label   string
	Name    string // for screen readers, when the label is not enough
	Title   string
	Kind    string // "", "primary", "danger", "plain", "link", "icon" (without words)
	URL     string // a link
	Opens   string // the id of a dialog
	Copy    string // the address of a text for the clipboard
	Action  string
	Body    map[string]any
	Done    string
	Then    string
	Pick    string
	Confirm *Confirm
	Off     string // why it cannot be used now
}

// Confirm asks before an action. With Label, the user types Value. With Password, the user gives the password, unless
// that happened a short time ago.
type Confirm struct {
	Plan         string `json:",omitempty"`
	Title, Text  string
	Points       []string // what will happen
	Label, Value string
	Button       string
	Password     bool
	Security     bool   // the password counts also when the instance does not ask for it before dangerous actions
	PasswordOK   string // the button of the password step
	Checks       []Field
}

type Dialog struct {
	ID, Title string
	Body      []any
	Wide      bool
}

type Menu struct {
	Label, Name string
	Items       []Button
}

type Table struct {
	Head   []string
	Rows   []Row
	Empty  string
	Search string // the label of a filter field, for a table with rows
	Keep   bool   // show the filter field without rows too
}

type Row struct {
	Cells []any
	Find  string // more text for the filter
	Group string // a heading for the rows below, in place of cells
}

// Cards are links to records: a list, or tiles with Grid.
type Cards struct {
	Items []Card
	Empty string
	Grid  bool
}

func (c Cards) withActions(scene string, actions ...any) []any {
	if len(c.Items) == 0 {
		return []any{Empty{scene, append([]any{Text(c.Empty)}, actions...)}}
	}
	return append([]any{c}, actions...)
}

// Put the create action by the empty message until there are cards to show.
func (p *Page) cards(cards Cards, scene string, action any) {
	if len(cards.Items) == 0 {
		p.Body = cards.withActions(scene, action)
		return
	}
	p.Body = []any{cards}
	if action != nil {
		p.Actions = append(p.Actions, action)
	}
}

type Card struct {
	Logo             HTML
	Image            string
	Title, URL, Name string
	Note             any
	Marks            []Mark
	Badges           []any
}

// Mark is the logo of something in a record, with its state.
type Mark struct {
	Logo        HTML
	Kind, Title string
}

func (c Card) Sign() any {
	if c.Image != "" {
		return HTML(`<img class="picture" width="28" height="28" alt="" src="` + template.HTMLEscapeString(c.Image) + `">`)
	}
	return cmp.Or(c.Logo, iconAt(c.URL))
}

// Sign is the picture before the words of a button.
func (b Button) Sign() HTML {
	if b.Logo != "" || b.Image != "" {
		return b.Logo
	}
	return iconOf(b.Label)
}

// Site is the address of something that runs.
type Site struct{ URL string }

func (s Site) Short() string {
	_, short, ok := strings.Cut(s.URL, "://")
	if !ok {
		return s.URL
	}
	return strings.TrimSuffix(short, "/")
}

// Meta are the facts below the heading of a page, in one line.
type Meta []any

// Columns puts what people look at now and then beside the main part, when there is room.
type Columns struct{ Main, Aside []any }

// Pulse says in one sentence how everything is, with the weather to it: "ok", "bad", or "" for a calm sea without sun.
type Pulse struct{ Kind, Title, Text string }

// Feed is what happened, the newest first.
type Feed []Happened
type Happened struct {
	State Badge
	Title any
	Note  string
	Time  any
}

// Steps lead a new team to its first deployment.
type Steps []Step
type Step struct {
	State, Icon, Title, Note string // the state is "done", "now", or "later"
	Action                   any
}

// Tiles are things to choose from. A Finder above them filters all tiles of the page.
type Tiles []Tile
type Tile struct {
	Button     Button
	Note, Find string
	More       any
}
type Finder struct{ Label, Placeholder string }

type LiveStatus struct {
	UUID    string
	Content any
}

type Badge struct{ Label, Kind string } // ok, bad, warn, busy, or ""

// Facts are names with values.
type Facts []Fact
type Fact struct {
	Name  string
	Value any
}

type Alert struct {
	Kind, Text string
	Action     any
}

// Hint is one line that can go away.
type Hint struct {
	Title, Text     string
	Action, Dismiss any
}

// Log shows lines of text and follows a source of new ones.
type Log struct {
	Label, Text, Source string
	Paused              bool
	Tools               bool // a filter, a button to stop following, and a download
}

//go:embed templates assets
var files embed.FS

var templates *template.Template

var ids atomic.Uint64

func init() { // render uses the templates, so they cannot be set in the declaration
	templates = template.Must(template.New("").Funcs(functions).ParseFS(files, "templates/*.html"))
}

var functions = template.FuncMap{
	"noResults": func(message string) Empty { return Empty{"search", []any{Text(cmp.Or(message, "Nothing found"))}} },
	"render":    render,
	"json":      func(v any) string { b, _ := json.Marshal(v); return string(b) },
	"str":       text,
	"kind":      func(v any) string { return reflect.TypeOf(v).Name() },
	"slug":      slug,
	"method":    func(action string) string { m, _, _ := strings.Cut(action, " "); return m },
	"path": func(action string) string {
		_, p, _ := strings.Cut(action, " ")
		if strings.HasPrefix(p, "/ui/") {
			return "/api" + p
		}
		return "/api/v1" + p
	},
	"has":    func(list any, v string) bool { return contains(list, v) },
	"hasPfx": strings.HasPrefix,
	"asset":  asset,
	"icon":   icon,
	"iconOf": iconOf,
	"id":     func() string { return fmt.Sprintf("f%d", ids.Add(1)) },
}

// ready gives the last cells icons in place of words where everybody knows the icon. The words stay for screen readers.
func (t Table) ready() Table {
	quiet := func(b Button) Button {
		if slices.Contains([]string{"Edit", "Delete", "Copy value", "Download"}, b.Label) && b.Off == "" {
			b.Kind, b.Title = strings.TrimSpace("icon "+strings.TrimPrefix(b.Kind, "link")), cmp.Or(b.Title, b.Label)
		}
		return b
	}
	t.Rows = slices.Clone(t.Rows)
	for i, row := range t.Rows {
		if len(row.Cells) < 2 {
			continue
		}
		row.Cells = slices.Clone(row.Cells)
		last := &row.Cells[len(row.Cells)-1]
		switch v := (*last).(type) {
		case Button:
			*last = quiet(v)
		case []any:
			v = slices.Clone(v)
			for j, item := range v {
				switch b := item.(type) {
				case Button:
					v[j] = quiet(b)
				case Link:
					if b.Label == "Edit" {
						v[j] = quiet(Button{Label: b.Label, URL: b.URL})
					}
				}
			}
			*last = v
		}
		t.Rows[i] = row
	}
	return t
}

// ready writes the name of a text filter into its field.
func (q Query) ready() Query {
	q.Fields = slices.Clone(q.Fields)
	for i, item := range q.Fields {
		if f, ok := item.(Field); ok && f.Type == "" {
			f.Placeholder = cmp.Or(f.Placeholder, f.Label)
			q.Fields[i] = f
		}
	}
	return q
}

func text(v any) string {
	if v == nil {
		return ""
	}
	if s, ok := v.(fmt.Stringer); ok {
		return s.String()
	}
	return store.String(v)
}

func contains(list any, v string) bool {
	switch l := list.(type) {
	case []string:
		for _, s := range l {
			if s == v {
				return true
			}
		}
	case []any:
		for _, s := range l {
			if text(s) == v {
				return true
			}
		}
	}
	return false
}

// slug makes an id from a label.
func slug(parts ...any) string {
	s := strings.ToLower(fmt.Sprint(parts...))
	return strings.Trim(strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '-'
	}, s), "-")
}

//go:embed words.txt
var wordList string

// words has the label and the help of fields that are columns of the database.
var words = sync.OnceValue(func() map[string]string {
	all := map[string]string{}
	for line := range strings.Lines(wordList) {
		name, text, _ := strings.Cut(strings.TrimSpace(line), " = ")
		all[name] = text
	}
	return all
})

func wordsFor(name string) (label, help string) {
	if text, ok := words()[name]; ok {
		label, help, _ = strings.Cut(text, " | ")
		return label, help
	}
	return spelled(strings.TrimSuffix(strings.TrimPrefix(name, "is_"), "_enabled"), false), ""
}

// proper has the names that are not written like other words.
var proper = map[string]string{}

func init() {
	for _, name := range strings.Fields("PostgreSQL MySQL MariaDB MongoDB KeyDB ClickHouse SQLite GitHub GitLab DigitalOcean WorkOS SMTP DNS IP URL ID API SSH SSL S3 CPU OIDC MCP") {
		proper[strings.ToLower(name)] = name
	}
}

// spelled makes a label from a key; title starts each word with a capital.
func spelled(key string, title bool) string {
	words := strings.FieldsFunc(key, func(r rune) bool { return r == '_' || r == '-' || r == ' ' })
	for i, w := range words {
		if name := proper[strings.ToLower(w)]; name != "" {
			words[i] = name
		} else if title || i == 0 {
			words[i] = strings.ToUpper(w[:1]) + w[1:]
		}
	}
	return strings.Join(words, " ")
}

func headline(key string) string { return spelled(key, true) }

// moment shows a time, which app.js moves to the zone of the browser.
func moment(t time.Time) template.HTML {
	if t.IsZero() {
		return ""
	}
	t = t.UTC()
	return template.HTML(`<time datetime="` + t.Format(time.RFC3339) + `">` + t.Format("2006-01-02 15:04") + `</time>`)
}

// ago shows how long something is past. The title has the time.
func ago(t time.Time) template.HTML {
	return template.HTML(strings.Replace(string(moment(t)), "<time ", "<time data-ago ", 1))
}

func (f Form) ready() Form {
	f.Submit = cmp.Or(f.Submit, "Save")
	f.Fields = slices.Clone(f.Fields)
	for i, item := range f.Fields {
		if field, ok := item.(Field); ok {
			field.Disabled = field.Disabled || f.Locked
			f.Fields[i] = field
			if field.Submits > 0 {
				f.Submit = ""
			}
		}
	}
	if f.Locked || f.Auto {
		f.Submit = ""
	}
	return f
}

// render shows a part with the template of its type.
func render(part any) (template.HTML, error) {
	switch p := part.(type) {
	case nil:
		return "", nil
	case template.HTML:
		return p, nil
	case string:
		if len(p) >= len("2006-01-02 15:04:05") && p[4] == '-' && p[13] == ':' {
			if t := store.ParseTime(p); !t.IsZero() {
				return moment(t), nil
			}
		}
		return template.HTML(template.HTMLEscapeString(p)), nil
	case []any:
		var all strings.Builder
		row := false // consecutive buttons and links share a row
		for _, item := range p {
			switch item.(type) {
			case Button, Link, Menu, Badge, LiveStatus, Site:
				if !row {
					all.WriteString(`<div class="row">`)
				}
				row = true
			case Dialog: // is not visible
			default:
				if row {
					all.WriteString("</div>")
				}
				row = false
			}
			h, err := render(item)
			if err != nil {
				return "", err
			}
			all.WriteString(string(h))
		}
		if row {
			all.WriteString("</div>")
		}
		return template.HTML(all.String()), nil
	}
	switch p := part.(type) {
	case Field:
		if p.Label == "" {
			label, help := wordsFor(p.Name)
			p.Label, p.Help = label, cmp.Or(p.Help, help)
		}
		part = p
	case Form:
		part = p.ready()
	case Table:
		part = p.ready()
	case Query:
		part = p.ready()
	}
	name := reflect.TypeOf(part)
	if name.Kind() == reflect.Pointer {
		name = name.Elem()
	}
	if t := templates.Lookup(name.Name()); t != nil && name.PkgPath() == "github.com/zontaggio/lighter/internal/web" {
		var b bytes.Buffer
		err := t.Execute(&b, part)
		return template.HTML(b.String()), err
	}
	return template.HTML(template.HTMLEscapeString(text(part))), nil
}

// Chart draws time and value pairs, with a zero baseline for positive measurements.
type Chart struct {
	Label, Unit string
	Series      [][2]float64
}

func (c Chart) Points() string {
	if len(c.Series) == 0 {
		return ""
	}
	from, to := c.Series[0][0], c.Series[len(c.Series)-1][0]
	low, high := 0., 0.
	for _, p := range c.Series {
		low = min(low, p[1])
		high = max(high, p[1])
	}
	var line strings.Builder
	for _, p := range c.Series {
		x := 600 * (p[0] - from) / max(1, to-from)
		y := 116. - 112*(p[1]-low)/max(1, high-low)
		fmt.Fprintf(&line, "%.1f,%.1f ", x, y)
	}
	return line.String()
}
func (c Chart) Latest() string {
	if len(c.Series) == 0 {
		return "No samples"
	}
	return fmt.Sprintf("%.2f %s", c.Series[len(c.Series)-1][1], c.Unit)
}
