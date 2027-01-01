package deploy

import (
	"strings"

	"github.com/zontaggio/lighter/internal/access"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/imagescan"
	"github.com/zontaggio/lighter/internal/store"
)

func imageRepository(image string) string {
	name, _, _ := strings.Cut(strings.ToLower(strings.TrimSpace(image)), "@")
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name = name[:i]
	}
	registry := imagescan.RegistryFromImage(name)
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
