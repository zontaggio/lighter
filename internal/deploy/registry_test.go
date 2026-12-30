package deploy

import "testing"

func TestSharedRegistry(t *testing.T) {
	a, r := setup(t)
	a.DB.Update(r, map[string]any{"docker_registry_image_name": "index.docker.io/library/web"})
	next := a.DB.New("applications", map[string]any{"build_pack": "dockerfile", "docker_registry_image_name": "web"})
	for _, tc := range []struct {
		pack, name string
		team       int64
		conflict   bool
	}{
		{"dockerfile", "web", 0, true}, {"nixpacks", "docker.io/web", 0, true}, {"railpack", "registry-1.docker.io/library/WEB", 0, true}, {"dockerimage", "web", 0, false}, {"dockercompose", "web", 0, false}, {"dockerfile", "", 0, false}, {"dockerfile", "localhost/web", 0, false}, {"dockerfile", "web", 1, false},
	} {
		next.Set("build_pack", tc.pack)
		next.Set("docker_registry_image_name", tc.name)
		if (ImageBuilder(a.DB, next, tc.team) != nil) != tc.conflict {
			t.Error(tc)
		}
	}
}
