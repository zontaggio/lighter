package imagescan

import (
	"encoding/base64"
	"github.com/zontaggio/lighter/internal/doc"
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
