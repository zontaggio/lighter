package git

import (
	"context"
	"encoding/json"
	"errors"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/remote"
	"github.com/zontaggio/lighter/internal/store"
)

type Detection struct {
	Dockerfiles, DockerComposeFiles []string
	EnvFiles                        map[string]*string
	DockerfilePorts                 map[string]*int
}

func (d Detection) BuildPack() string {
	for i, files := range [][]string{d.DockerComposeFiles, d.Dockerfiles} {
		if slices.ContainsFunc(files, func(file string) bool { return !strings.Contains(file, "/") }) {
			return []string{"dockercompose", "dockerfile"}[i]
		}
	}
	return ""
}

func ParseDetection(raw string) Detection {
	var d Detection
	raw = strings.TrimSpace(raw)
	var data map[string]any
	if json.Unmarshal([]byte(raw[strings.LastIndexByte(raw, '\n')+1:]), &data) != nil {
		return d
	}
	for _, field := range []string{"dockerfiles", "dockerComposeFiles", "envFiles", "dockerfilePorts"} {
		switch data[field].(type) {
		case nil, []any, map[string]any:
		default:
			return d
		}
	}
	files := func(field string, defaults ...string) []string {
		values, _ := data[field].([]any)
		var out []string
		for _, v := range values {
			if f, ok := v.(string); ok {
				out = append(out, f)
			}
		}
		rank := func(file string) int {
			n := 2 * strings.Count(file, "/")
			if !slices.Contains(defaults, strings.ToLower(path.Base(file))) {
				n++
			}
			return n
		}
		slices.SortStableFunc(out, func(a, b string) int { return rank(a) - rank(b) })
		return out
	}
	d.Dockerfiles = files("dockerfiles", "dockerfile")
	d.DockerComposeFiles = files("dockerComposeFiles", "docker-compose.yml", "docker-compose.yaml")
	d.EnvFiles = map[string]*string{}
	d.DockerfilePorts = map[string]*int{}
	env, _ := data["envFiles"].(map[string]any)
	for k, v := range env {
		if text, ok := v.(string); ok {
			d.EnvFiles[k] = &text
		} else if v == nil {
			d.EnvFiles[k] = nil
		}
	}
	ports, _ := data["dockerfilePorts"].(map[string]any)
	for k, v := range ports {
		d.DockerfilePorts[k] = nil
		if _, ok := v.(bool); ok {
			continue
		}
		if s := store.String(v); strings.Trim(s, "0123456789") == "" {
			if p := int(store.ToInt(v)); p > 0 && p <= 65535 {
				d.DockerfilePorts[k] = &p
			}
		}
	}
	return d
}

var basePath = regexp.MustCompile(`^[a-zA-Z0-9_./-]*$`)

// Detect reads regular blobs from a partial clone without checking out the working tree.
func Detect(ctx context.Context, a *app.App, r, server *store.Row, base string) (Detection, error) {
	base = strings.Trim(base, "/")
	if !basePath.MatchString(base) || slices.ContainsFunc(strings.Split(base, "/"), func(p string) bool { return p == "." || p == ".." }) {
		return Detection{}, errors.New("Invalid repository base directory.")
	}
	tree := "HEAD"
	if base != "" {
		tree += ":" + base
	}
	id := store.NewID()
	dir := "/tmp/" + id
	clone, err := Import(ctx, a, r, Options{UUID: id, BaseDir: dir + "/checkout", OnServer: true, OnlyCheckout: true})
	if err != nil {
		return Detection{}, err
	}
	cmd := strings.Replace(clone.Commands, " clone ", " clone --quiet --filter=blob:none ", 1)
	scan := strings.NewReplacer("@TREE@", remote.Quote(tree), "@GIT@", clone.Git).Replace(scanFiles)
	script := "cd " + dir + " || exit 1; exec 3>&1; exec >&2 && " + cmd + " && cd " + dir + "/checkout && exec >&3 3>&- && { " + scan + "; }"
	ctx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	defer remote.Try(context.WithoutCancel(ctx), a.Remote, server, "rm -rf "+dir)
	output, err := remote.Run(ctx, a.Remote, server, "mkdir -m 700 "+dir+" || exit 1", "sh -c "+remote.Quote(script))
	if err != nil {
		return Detection{}, err
	}
	return ParseDetection(output), nil
}

const scanFiles = `tab=$(printf "\t"); git -c core.quotePath=false ls-tree -r @TREE@ >../tree || exit 1; awk -F '\t' '{ split($1, meta, " "); if (meta[1] != "100644" && meta[1] != "100755") next; path = $2; lower = tolower(path); name = lower; sub(/.*\//, "", name); if (name ~ /^dockerfile(\.[a-z0-9_-]+)?$/) kind = "dockerfile"; else if (name ~ /^(docker-)?compose\.ya?ml$/) kind = "compose"; else if (lower ~ /^\.env\.(example|sample|template|dist|local\.example)$/) kind = "env"; else next; print kind "\t" meta[3] "\t" path }' ../tree | while IFS="$tab" read -r kind object file; do case "$kind" in dockerfile) @GIT@ cat-file blob "$object" </dev/null >../blob || exit 1; port=$(awk '{ sub(/\r$/, "") } toupper($1) == "EXPOSE" { split($2, p, "/"); if (p[1] ~ /^[0-9]+$/ && p[1] + 0 > 0 && p[1] + 0 <= 65535) print p[1] + 0; exit }' ../blob); jq -nc --arg file "$file" --argjson port "${port:-null}" '{kind:"dockerfile",file:$file,port:$port}' ;; compose) jq -nc --arg file "$file" '{kind:"compose",file:$file}' ;; env) @GIT@ cat-file blob "$object" </dev/null >../blob || exit 1; head -c 65536 ../blob | jq -Rsc --arg file "$file" '{kind:"env",file:$file,content:.}' ;; esac || exit 1; done >../files && jq -sc '{dockerfiles: map(select(.kind == "dockerfile") | .file), dockerComposeFiles: map(select(.kind == "compose") | .file), envFiles: (map(select(.kind == "env") | {(.file): .content}) | add // {}), dockerfilePorts: (map(select(.kind == "dockerfile") | {(.file): .port}) | add // {})}' ../files`
