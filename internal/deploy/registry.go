package deploy

import (
	"encoding/base64"
	"jangada/internal/access"
	"jangada/internal/doc"
	"jangada/internal/store"
	"strings"
)

// NormalizeRegistry collapses the historical Docker Hub login aliases.
func NormalizeRegistry(raw string) string {
	host := strings.ToLower(strings.TrimSpace(raw))
	if _, rest, ok := strings.Cut(host, "://"); ok {
		host = rest
	}
	host, _, _ = strings.Cut(host, "/")
	switch host {
	case "index.docker.io", "registry-1.docker.io", "registry.hub.docker.com":
		return "docker.io"
	}
	return host
}

func RegistryFromImage(image string) string {
	first, _, ok := strings.Cut(strings.TrimSpace(image), "/")
	if ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		return NormalizeRegistry(first)
	}
	return "docker.io"
}

// SingleRegistryConfig returns only the selected registry's basic auth, as
// base64 Docker config JSON. A helper takes priority over stale inline auth.
func SingleRegistryConfig(raw, registry string) (status, config string) {
	registry = NormalizeRegistry(registry)
	value, err := doc.ParseJSON(raw)
	root, ok := value.(*doc.Map)
	if err != nil || !ok {
		return "none", ""
	}
	if store, _ := root.Get("credsStore").(string); store != "" {
		return "helper", ""
	}
	for _, host := range root.Map("credHelpers").Keys() {
		if NormalizeRegistry(host) == registry {
			return "helper", ""
		}
	}
	auths := root.Map("auths")
	for _, host := range auths.Keys() {
		if NormalizeRegistry(host) != registry {
			continue
		}
		entry := auths.Map(host)
		auth, _ := entry.Get("auth").(string)
		decoded, err := base64.StdEncoding.DecodeString(auth)
		if err != nil {
			decoded, err = base64.RawStdEncoding.DecodeString(auth)
		}
		if err != nil || strings.ContainsAny(auth, "\r\n") || !strings.Contains(string(decoded), ":") {
			user, _ := entry.Get("username").(string)
			pass, _ := entry.Get("password").(string)
			if user == "" || pass == "" || strings.Contains(user, ":") {
				continue
			}
			auth = base64.StdEncoding.EncodeToString([]byte(user + ":" + pass))
		}
		if registry == "docker.io" {
			registry = "https://index.docker.io/v1/"
		}
		data, _ := doc.New("auths", doc.New(registry, doc.New("auth", auth))).MarshalJSON()
		return "ok", base64.StdEncoding.EncodeToString(data)
	}
	return "none", ""
}

func imageRepository(image string) string {
	name, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(image)), "@")
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name = name[:i]
	}
	registry := RegistryFromImage(name)
	if first, rest, ok := strings.Cut(name, "/"); ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		name = rest
	}
	if registry == "docker.io" && !strings.Contains(name, "/") {
		name = "library/" + name
	}
	return registry + "/" + name
}

// ImageOutsideAccess checks the consumers of a push, including resources the writer cannot list.
func ImageOutsideAccess(d *store.DB, actor *access.Actor, team int64, r *store.Row) bool {
	if r.Blank("docker_registry_image_name") || r.Str("build_pack") == "dockerimage" || r.Str("build_pack") == "dockercompose" || actor.CanTeam(access.Write, team) {
		return false
	}
	want := imageRepository(r.Str("docker_registry_image_name"))
	matches := func(image string) bool { return image != "" && imageRepository(image) == want }
	for _, table := range access.ResourceTables {
		for _, other := range d.All(table, "environment_id IN (SELECT e.id FROM environments e JOIN projects p ON p.id=e.project_id WHERE p.team_id=?)", team) {
			if table == "applications" && other.ID() == r.ID() || actor.Can(access.Write, other) {
				continue
			}
			switch table {
			case "applications":
				if matches(other.Str("docker_registry_image_name")) {
					return true
				}
				if other.Str("build_pack") != "dockercompose" {
					continue
				}
			case "services":
				for _, part := range []string{"service_applications", "service_databases"} {
					for _, v := range d.All(part, "service_id=?", other.ID()) {
						if matches(v.Str("image")) {
							return true
						}
					}
				}
			default:
				if other.Has("image") && matches(other.Str("image")) {
					return true
				}
				continue
			}
			if stack, err := doc.ParseMap(other.Str("docker_compose_raw")); err == nil && stack.Map("services") != nil {
				services := stack.Map("services")
				for _, key := range services.Keys() {
					if service := services.Map(key); service != nil && matches(service.Str("image")) {
						return true
					}
				}
			}
		}
	}
	return false
}

// ImageBuilder finds a second writer to the same registry repository. Different
// tags still collide because builds push a commit tag as well.
func ImageBuilder(db *store.DB, r *store.Row, team int64) *store.Row {
	if r.Blank("docker_registry_image_name") || r.Str("build_pack") == "dockerimage" || r.Str("build_pack") == "dockercompose" {
		return nil
	}
	key := imageRepository(r.Str("docker_registry_image_name"))
	for _, other := range db.All("applications", "id != ? AND docker_registry_image_name IS NOT NULL AND build_pack NOT IN ('dockerimage','dockercompose') AND environment_id IN (SELECT e.id FROM environments e JOIN projects p ON e.project_id=p.id WHERE p.team_id=?)", r.ID(), team) {
		if imageRepository(other.Str("docker_registry_image_name")) == key {
			return other
		}
	}
	return nil
}
