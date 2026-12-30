// Parity runs all tests and prints, as Markdown, which parts of Coolify they cover: the operations of its OpenAPI
// document, its pages, jobs, notifications, commands, and MCP tools, and the files of its own tests.
//
//	go run ./tools/parity upstream > PARITY.md
//
// An operation counts when a test got a success answer for it. Every other part is a file of upstream, and a line
// in docs/parity/*.txt names the tests that prove it, or says why it is not here. A file of tests with more cases
// than ours is only partly covered, and its line says what no test here shows:
//
//	Livewire/Project/Database/Import.php = TestImportPage TestRestore
//	Livewire/Subscription/Index.php = not here: sells Coolify Cloud
//	tests/Feature/ApplicationRedirectTest.php = TestRedirect
//	tests/Feature/OauthControllerTest.php = partly TestOIDC TestOAuthGitlab: callback errors of each provider
package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

var kinds = []struct{ dir, title string }{{"app/Livewire", "Pages and their parts"}, {"app/Jobs", "Jobs"}, {"app/Notifications", "Notifications"},
	{"app/Console/Commands", "Commands"}, {"app/Mcp/Tools", "MCP tools"}, {"tests", "Files with tests"}}

func main() {
	upstream := os.Args[1]
	dir := must(os.MkdirTemp("", "parity"))
	defer os.RemoveAll(dir)
	log := filepath.Join(dir, "log")
	passed := test(log)

	have, miss := operations(filepath.Join(upstream, "openapi.yaml"), lines(log))
	fmt.Printf("# Parity with Coolify 4.7.13\n\nMade by `go run ./tools/parity upstream`. A part counts only when a passing test covers it.\n\n")
	fmt.Printf("| Part | Covered | Partly covered | Not covered | Left out |\n|---|---:|---:|---:|---:|\n| API operations | %d | 0 | %d | 0 |\n", len(have), len(miss))
	known := map[string]string{}
	for _, f := range must(filepath.Glob("docs/parity/*.txt")) {
		for _, l := range lines(f) {
			if name, proof, ok := strings.Cut(l, " = "); ok {
				known[name] = proof
			}
		}
	}
	details := ""
	for _, k := range kinds {
		var out, open, partly []string
		covered := 0
		must(0, filepath.WalkDir(filepath.Join(upstream, k.dir), func(path string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() || k.dir == "tests" && !strings.HasSuffix(path, "Test.php") {
				return err
			}
			name := strings.TrimPrefix(must(filepath.Rel(upstream, path)), "app/")
			proof := known[name]
			delete(known, name)
			if why, ok := strings.CutPrefix(proof, "not here: "); ok {
				out = append(out, name+"`: "+why)
				return nil
			}
			proof, note, _ := strings.Cut(proof, ": ")
			proof, part := strings.CutPrefix(proof, "partly ")
			tests := strings.Fields(proof)
			if len(tests) > 0 && !slices.ContainsFunc(tests, func(t string) bool { return !passed[t] }) {
				if part {
					partly = append(partly, name+"`: "+note)
				} else {
					covered++
				}
				return nil
			}
			open = append(open, strings.TrimSpace(name+"` "+proof))
			return nil
		}))
		fmt.Printf("| %s | %d | %d | %d | %d |\n", k.title, covered, len(partly), len(open), len(out))
		details += list(k.title+": not covered", open) + list(k.title+": partly covered, and what no test here shows", partly) + list(k.title+": left out", out)
	}
	for i := range miss {
		miss[i] += "`"
	}
	fmt.Print(list("API operations: not covered", miss), details)
	for name := range known {
		fmt.Fprintln(os.Stderr, "no such file in Coolify:", name)
	}
}

func list(title string, items []string) string {
	if len(items) == 0 {
		return ""
	}
	slices.Sort(items)
	return fmt.Sprintf("\n## %s (%d)\n\n- `%s\n", title, len(items), strings.Join(items, "\n- `"))
}

// test runs all tests and returns the names of those that passed. The tests write the answers of the API to log.
func test(log string) map[string]bool {
	c := exec.Command("go", "test", "-count=1", "-json", "./...")
	c.Env, c.Stderr = append(os.Environ(), "PARITY_LOG="+log), os.Stderr
	out, _ := c.Output() // a failed test does not count
	passed := map[string]bool{}
	for l := range strings.Lines(string(out)) {
		var e struct{ Action, Test string }
		if json.Unmarshal([]byte(l), &e); e.Action == "pass" {
			passed[e.Test] = true
		} else if e.Action == "fail" && e.Test != "" {
			fmt.Fprintln(os.Stderr, "failed:", e.Test)
		}
	}
	return passed
}

func operations(file string, answers []string) (have, miss []string) {
	var api struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	must(0, yaml.Unmarshal(must(os.ReadFile(file)), &api))
	done := map[string]bool{} // "GET /servers"
	for _, l := range answers {
		if status, what, _ := strings.Cut(l, " "); status < "300" {
			method, path, _ := strings.Cut(what, " ")
			path = strings.TrimPrefix(strings.TrimPrefix(path, "/api"), "/v1")
			done[method+" "+path] = true
		}
	}
	param := regexp.MustCompile(`\\\{[^}]*\\\}`)
	for path, methods := range api.Paths {
		fixed := func(p string) bool { _, ok := api.Paths[p]; return ok && !strings.Contains(p, "{") }
		pattern := regexp.MustCompile("^" + param.ReplaceAllString(regexp.QuoteMeta(path), "[^/]+") + "$")
		for method := range methods {
			method = strings.ToUpper(method)
			if !slices.Contains([]string{"GET", "POST", "PUT", "PATCH", "DELETE"}, method) {
				continue
			}
			found := false
			for d := range done {
				verb, p, _ := strings.Cut(d, " ")
				found = found || verb == method && pattern.MatchString(p) && (p == path || !fixed(p))
			}
			if found {
				have = append(have, method+" "+path)
			} else {
				miss = append(miss, method+" "+path)
			}
		}
	}
	return have, miss
}

func lines(file string) []string {
	f := must(os.Open(file))
	defer f.Close()
	var all []string
	for s := bufio.NewScanner(f); s.Scan(); {
		all = append(all, s.Text())
	}
	return all
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}
