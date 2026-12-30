// Parity compares the operations in the OpenAPI document of Coolify with the recordings that the contract test
// replays, and prints a Markdown list. An operation counts only when a recording has a success answer for it.
//
//	go run ./tools/parity upstream/openapi.yaml > PARITY.md
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

func main() {
	raw, err := os.ReadFile(os.Args[1])
	if err != nil {
		panic(err)
	}
	var api struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(raw, &api); err != nil {
		panic(err)
	}
	type answer struct {
		Do     string
		Status int
	}
	done := []answer{}
	files, _ := filepath.Glob("internal/contract/testdata/recorded/*.jsonl")
	for _, f := range files {
		in, err := os.Open(f)
		if err != nil {
			panic(err)
		}
		lines := bufio.NewScanner(in)
		lines.Buffer(nil, 64<<20)
		for lines.Scan() {
			var a answer
			if json.Unmarshal(lines.Bytes(), &a); a.Status < 300 {
				a.Do, _, _ = strings.Cut(a.Do, "?")
				done = append(done, a)
			}
		}
		in.Close()
	}
	param := regexp.MustCompile(`\\\{[^}]*\\\}`)
	var have, miss []string
	for path, methods := range api.Paths {
		fixed := func(p string) bool { _, ok := api.Paths[p]; return ok && !strings.Contains(p, "{") }
		pattern := regexp.MustCompile("^" + param.ReplaceAllString(regexp.QuoteMeta(path), "[^/]+") + "$")
		for method := range methods {
			m := strings.ToUpper(method)
			if !slices.Contains([]string{"GET", "POST", "PUT", "PATCH", "DELETE"}, m) {
				continue
			}
			ok := slices.ContainsFunc(done, func(a answer) bool {
				verb, p, _ := strings.Cut(a.Do, " ")
				return verb == m && pattern.MatchString(p) && (p == path || !fixed(p))
			})
			if ok {
				have = append(have, path+" "+m)
			} else {
				miss = append(miss, path+" "+m)
			}
		}
	}
	slices.Sort(have)
	slices.Sort(miss)
	fmt.Printf("API operations with a recorded answer from the official Coolify that this program repeats: %d of %d.\n", len(have), len(have)+len(miss))
	for _, part := range []struct {
		title string
		list  []string
	}{{"Tested", have}, {"Not tested", miss}} {
		fmt.Printf("\n### %s (%d)\n\n", part.title, len(part.list))
		for _, l := range part.list {
			path, method, _ := strings.Cut(l, " ")
			fmt.Printf("- `%s %s`\n", method, path)
		}
	}
}
