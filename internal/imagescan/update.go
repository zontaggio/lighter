package imagescan

import (
	"cmp"
	"encoding/json"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/compose"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

const (
	noComposeService = "No service of the compose file runs this image in a way Lighter can change. Change the version in the compose file."
	otherWay         = "The compose file sets this image in a way Lighter cannot change. Change the version in the compose file."
)

func refuse(message string) error { return app.Fail(409, message) }

func isCompose(r *store.Row) bool {
	return r.T.Name == "applications" && r.Str("build_pack") == "dockercompose"
}

// blockedReason tells why Coolify cannot switch the image of a scan, or "".
func blockedReason(db *store.DB, scan, owner *store.Row) string {
	if isCompose(owner) {
		if why := composeRefusal(db, owner); why != "" {
			return why
		}
		if len(composeMatches(db, owner, scan.Str("image_ref"))) == 0 {
			return noComposeService
		}
	} else if owner.T.Name != "applications" && len(variableKeys(owner.Str("image"))) > 0 {
		if _, ok := variableOf(owner.Str("image")); !ok {
			return otherWay
		}
	}
	if runsOther(db, scan, owner) {
		return "The running image is not the scanned image. Scan it again to check for newer versions."
	}
	return ""
}

func composeRefusal(db *store.DB, r *store.Row) string {
	switch {
	case db.Exists("application_settings", "application_id = ? AND is_raw_compose_deployment_enabled = 1", r.ID()):
		return "This app deploys its compose file as written. Change the version in the compose file, then redeploy."
	case r.Int("compose_parsing_version") < 3:
		return "Change the version in the compose file of this app, then redeploy."
	case !r.Blank("docker_compose_custom_build_command"):
		return "This app uses a custom build command, so Lighter cannot choose the image. Change the image in your compose file."
	case !r.Blank("docker_compose_custom_start_command"):
		return "This app uses a custom start command, so Lighter cannot choose the image. Change the image in your compose file."
	}
	return ""
}

func rawServices(r *store.Row) *doc.Map {
	m, err := doc.ParseMap(r.Str("docker_compose_raw"))
	if err != nil {
		return doc.New()
	}
	return m.Map("services")
}

// match is a service of a Compose file that runs an image, and how the file names it.
type match struct {
	name, current, variable string
	of                      variable
}

func composeMatches(db *store.DB, r *store.Row, image string) (out []match) {
	services := rawServices(r)
	for _, name := range services.Keys() {
		written := strings.TrimSpace(services.Map(name).Str("image"))
		m := match{name: name, current: compose.ImageOverride(r, name, written)}
		if v, ok := variableOf(written); ok {
			m.of, m.variable = v, v.key
			m.current = v.image(store.String(valueOf(db, r, v.key)))
		} else if len(variableKeys(written)) > 0 {
			continue
		}
		if sameTag(m.current, image) {
			out = append(out, m)
		}
	}
	return out
}

func variableRow(db *store.DB, r *store.Row, key string) *store.Row {
	return db.One("environment_variables", "resourceable_type = ? AND resourceable_id = ? AND key = ? AND is_preview = 0", app.Class(r.T.Name), r.ID(), key)
}

func valueOf(db *store.DB, r *store.Row, key string) any {
	if row := variableRow(db, r, key); row != nil {
		return row.Get("value")
	}
	return nil
}

func sameTag(a, b string) bool {
	x, err := ParseRef(strings.TrimSpace(a))
	y, err2 := ParseRef(strings.TrimSpace(b))
	return err == nil && err2 == nil && x.Digest == "" && y.Digest == "" && x.Name() == y.Name() && cmp.Or(x.Tag, "latest") == cmp.Or(y.Tag, "latest")
}

// Update switches a resource to the versions of an action, which must come from the last scan. A newer tag changes the
// configuration, so later deployments keep it; a newer build of the same tag is pulled by the next start. Start queues
// that start: when it fails, nothing changes.
func Update(a *app.App, r *store.Row, x *Action, start func(*store.DB) error) error {
	if r.T.Name == "applications" && r.Str("build_pack") != "dockerimage" && !isCompose(r) {
		return refuse("Lighter builds the image of this app, so there is no image to update.")
	}
	if len(x.Parts) == 0 || !x.Button {
		return refuse("Lighter cannot run this update. Follow the steps on this page instead.")
	}
	pins := map[string]string{}
	return a.DB.Tx(func(d *store.DB) error {
		u := update{db: d, r: d.Find(r.T.Name, r.ID()), values: map[string]string{}, users: map[string]string{}}
		for _, p := range x.Parts {
			if p.Digest != "" {
				ref, err := ParseRef(p.Image)
				if err != nil || !imageID.MatchString(p.Digest) {
					return refuse("Lighter does not know the digest of the newer build. Check for newer versions again.")
				}
				pins[p.Image] = ref.Name() + "@" + p.Digest
				continue
			}
			ref, _ := ParseRef(p.Ref)
			if err := u.change(p, ref.Tag, x.Parts); err != nil {
				return err
			}
		}
		if err := u.save(); err != nil {
			return err
		}
		if len(pins) > 0 {
			saveState(d, key("pins", r), pinned{Pins: pins}, store.Now().Add(6*time.Hour))
		}
		return start(d)
	})
}

type update struct {
	db     *store.DB
	r      *store.Row
	raw    *doc.Map          // the changed Compose file of a service
	values map[string]string // variables to set
	users  map[string]string // the services of the Compose file whose image a variable sets
}

func (u *update) change(p Part, tag string, all []Part) error {
	switch {
	case isCompose(u.r):
		return u.app(p, tag)
	case u.r.T.Name == "applications":
		u.db.Update(u.r, Fields{"docker_registry_image_tag": tag})
	case u.r.T.Name == "services":
		return u.service(p, tag, all)
	default:
		u.db.Update(u.r, Fields{"image": withoutTag(strings.TrimSpace(u.r.Str("image"))) + ":" + tag})
	}
	return nil
}

func (u *update) variable(service string, v variable, current, tag string) error {
	value := v.valueFor(current, tag)
	if old, ok := u.values[v.key]; ok && old != value {
		return refuse("The variable " + v.key + " sets more than one of these images. Change the versions in the compose file.")
	}
	u.values[v.key], u.users[service] = value, v.key
	return nil
}

func (u *update) app(p Part, tag string) error {
	if why := composeRefusal(u.db, u.r); why != "" {
		return refuse(why)
	}
	matches := composeMatches(u.db, u.r, p.Image)
	if len(matches) == 0 {
		return refuse(noComposeService)
	}
	services := rawServices(u.r)
	overrides := compose.ImageOverrides(u.r)
	for _, m := range matches {
		if m.variable != "" {
			if err := u.variable(m.name, m.of, m.current, tag); err != nil {
				return err
			}
			continue
		}
		overrides[m.name] = Fields{"from": strings.TrimSpace(services.Map(m.name).Str("image")), "to": withoutTag(m.current) + ":" + tag}
	}
	if len(overrides) > 0 {
		u.db.Update(u.r, Fields{"docker_compose_image_overrides": overrides})
	}
	return nil
}

func (u *update) service(p Part, tag string, all []Part) error {
	owners := Owners(u.db, u.r)
	image := strings.TrimSpace(p.Owner.Str("image"))
	if len(variableKeys(image)) > 0 {
		v, ok := variableOf(image)
		current := configured(u.db, p.Owner)
		if !ok || !sameTag(current, p.Image) {
			return refuse(otherWay)
		}
		for _, o := range owners {
			if other, ok := variableOf(o.Str("image")); ok && other.key == v.key && !slices.ContainsFunc(all, func(x Part) bool { return x.Owner.UUID() == o.UUID() }) {
				return refuse("The variable " + v.key + " also sets the image of " + o.Str("name") + ". Change the versions in the compose file.")
			}
		}
		return u.variable(p.Owner.Str("name"), v, current, tag)
	}
	if u.raw == nil {
		u.raw, _ = doc.ParseMap(u.r.Str("docker_compose_raw"))
	}
	if u.raw.Map("services").Len() == 0 {
		return refuse("The compose file of this service is not valid.")
	}
	changed := false
	for _, o := range owners {
		if !sameTag(o.Str("image"), p.Image) {
			continue
		}
		written, now := u.raw.Map("services").Map(o.Str("name")), strings.TrimSpace(o.Str("image"))
		if strings.TrimSpace(written.Str("image")) != now {
			return refuse("The compose file sets the image of " + o.Str("name") + " in another way. Change it in the compose file.")
		}
		written.Set("image", withoutTag(now)+":"+tag)
		u.db.Update(o, Fields{"image": withoutTag(now) + ":" + tag})
		changed = true
	}
	if !changed && !slices.ContainsFunc(all, func(x Part) bool { return x.Owner.UUID() != p.Owner.UUID() && sameTag(x.Image, p.Image) }) {
		return refuse("No application or database of this service runs this image.")
	}
	return nil
}

// save stores the Compose file and the variables. A variable may set only the images that change.
func (u *update) save() error {
	if len(u.users) > 0 {
		m, err := doc.ParseMap(u.r.Str("docker_compose_raw"))
		if err != nil {
			return refuse("The compose file is not valid.")
		}
		services := m.Map("services")
		for _, name := range services.Keys() {
			v, ok := variableOf(services.Map(name).Str("image"))
			if ok && u.values[v.key] != "" && u.users[name] == "" {
				return refuse("The variable " + v.key + " also sets the image of " + name + ". Change the versions in the compose file.")
			}
			if u.users[name] != "" {
				services.Map(name).Delete("image")
			}
		}
		rest, _ := json.Marshal(m)
		for name := range u.values {
			if regexp.MustCompile(`\$\{?` + name + `(?:[^A-Za-z0-9_]|$)`).Match(rest) {
				return refuse("The compose file uses the variable " + name + " in another place too. Change the version in the compose file.")
			}
		}
	}
	for name, value := range u.values {
		row := variableRow(u.db, u.r, name)
		switch {
		case row == nil:
			u.db.Create("environment_variables", Fields{"key": name, "value": value, "is_preview": false, "resourceable_type": app.Class(u.r.T.Name), "resourceable_id": u.r.ID()})
			continue
		case row.Bool("is_shown_once"):
			return refuse("The variable " + name + " is locked, so Lighter does not change it.")
		case strings.Contains(row.Str("value"), "{{"):
			return refuse("The variable " + name + " refers to another variable. Change the version there.")
		}
		u.db.Update(row, Fields{"value": value})
	}
	if u.raw != nil {
		u.db.Update(u.r, Fields{"docker_compose_raw": doc.Dump(u.raw, 10, 2)})
	}
	return nil
}

// pinned makes the next start pull exactly the builds that were scanned, and give them their tags.
type pinned struct {
	Pins  map[string]string // by the image that they replace
	Taken []int64           // the servers that have them
}

func pinName(image string) string {
	ref, err := ParseRef(strings.TrimSpace(image))
	if err != nil {
		return strings.TrimSpace(image)
	}
	if ref.Digest != "" {
		return ref.Name() + "@" + ref.Digest
	}
	return ref.Name() + ":" + cmp.Or(ref.Tag, "latest")
}

// TakePins returns the image to pull for each tag, and uses the pins up. An application deploys to each of its servers
// once, so with a server each one gets the pins of a set once.
func TakePins(a *app.App, r, on *store.Row) (pins map[string]string) {
	a.DB.Tx(func(d *store.DB) error {
		var p pinned
		name := key("pins", r)
		if !loadState(d, name, &p) || on != nil && slices.Contains(p.Taken, on.ID()) {
			return nil
		}
		pins = p.Pins
		if on == nil {
			forget(d, name)
		} else {
			p.Taken = append(p.Taken, on.ID())
			raw, _ := json.Marshal(p)
			d.Exec("UPDATE image_scan_state SET value = ? WHERE name = ?", string(raw), name)
		}
		return nil
	})
	return pins
}

// PinFor returns the image to pull for one image of a start, or "".
func PinFor(pins map[string]string, image string) string {
	for ref, pull := range pins {
		if pinName(ref) == pinName(image) {
			return pull
		}
	}
	return ""
}

// PullPinned pulls the exact build and gives it the tag of the image. When the registry no longer has it, the tag is
// pulled as usual.
func PullPinned(on *store.Row, image, pull string) string {
	prefix, image, pull := commands{user: on.Str("user")}.dockerConfig(), remote.Quote(image), remote.Quote(pull)
	return prefix + "docker pull " + pull + " && " + prefix + "docker tag " + pull + " " + image + " || " + prefix + "docker pull " + image
}
