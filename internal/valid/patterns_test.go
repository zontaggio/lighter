package valid

import (
	"regexp"
	"strings"
	"testing"
)

func TestBucketNames(t *testing.T) {
	for _, b := range []string{"abc", "coolify-backups", "CoolifyBackups", "coolify.backups", "backup-123", strings.Repeat("a", 63)} {
		if !Bucket(b) {
			t.Error(b)
		}
	}
	for _, b := range []string{"ab", strings.Repeat("a", 64), "a_b", "-abc", "abc-", ".abc", "abc.", "a..b", "a.-b", "a-.b", "192.168.1.1", "lab; id; #", "lab$(id)", "lab\x60id\x60", "lab|id", "lab&id", "lab bucket", "lab\nid"} {
		if Bucket(b) {
			t.Error(b)
		}
	}
}

func TestPatternBoundaries(t *testing.T) {
	for input, re := range map[string]*regexp.Regexp{"/Dockerfile": FilePathPattern, "/apps/web": DirectoryPattern, "production": DockerTargetPattern, "coolify": NetworkPattern, "data": VolumeNamePattern, "deploy": ServerUserPattern, "npm run build": ShellSafePattern, "app_user": DBIdentifierPattern, "Secret123": DBPasswordPattern, "8080:80": PortMappingsPattern} {
		if !re.MatchString(input) || re.MatchString(input+"\n") {
			t.Error(input)
		}
	}
}

func TestShellPaths(t *testing.T) {
	for _, p := range []string{"", "/var/lib/data", "./relative/path", "named-volume", "my_volume_123", "C:/Windows/Path", "volume.with.dots", "/path with spaces"} {
		if err := ShellPath(p, "path"); err != nil {
			t.Error(err)
		}
	}
	for _, p := range []string{"", "init.sql", "01_schema.sql", "setup-db.sql", "create_test_db.sql", "init-script.sh", "UPPERCASE.SQL", "mixed_Case-File.sql", "file123.sql", "a"} {
		if err := Filename(p, "script"); err != nil {
			t.Error(err)
		}
	}
	for _, bad := range []string{"\x60id\x60", "$(id)", "$(echo $(id))", "${HOME}", "|", "&", ";", "\n", "\r", "\t", ">", "<", "| cat /tmp/test;"} {
		for _, context := range []string{"database name", "collection name", "init script filename"} {
			if err := ShellPath("name"+bad+"file", context); err == nil || !strings.Contains(err.Error(), context) || Filename("file"+bad, context) == nil {
				t.Error(context, bad)
			}
		}
	}
	for _, p := range []string{"../init", "..", "a..b", "dir/file", "dir\\file", "/tmp/file", "C:\\tmp\\file", "bad\x00file", "../$(id)", "a b", "*", "?", "[abc]", "~root", "a'b", "a\"b"} {
		if err := Filename(p, "script"); err == nil || !strings.Contains(err.Error(), "script") {
			t.Error(p)
		}
	}
}

func TestDatabaseCredentials(t *testing.T) {
	for _, rules := range [][]any{DBIdentifier, DBPassword} {
		for _, pattern := range []bool{true, false} {
			list := rules
			if !pattern {
				list = rules[:len(rules)-1]
			}
			for _, required := range []bool{false, true} {
				if required {
					list = Require(list)
				}
				for value, want := range map[any]bool{nil: !required, "a": true, 123: false, "a$b": !pattern, strings.Repeat("X", 129): false} {
					if ok := len(Check(map[string]any{"value": value}, Rules{"value": list})) == 0; ok != want {
						t.Error(list, value, ok)
					}
				}
			}
		}
	}
	for _, tc := range []struct {
		pattern           *regexp.Regexp
		allowed, rejected []string
	}{
		{DBIdentifierPattern, []string{"postgres", "_admin", "MyDatabase", "App_DB_1", "a", "ROOT", "db2user", strings.Repeat("x", 63)}, []string{"1user", "my-user", "my.user", strings.Repeat("x", 64)}},
		{DBPasswordPattern, []string{"SecurePass123", "!@#%^*()_+-=[]{}:,.?/~", strings.Repeat("x", 128)}, nil},
	} {
		for _, value := range tc.allowed {
			if !tc.pattern.MatchString(value) {
				t.Error(value)
			}
		}
		for _, ch := range "\x60$;|&<>\\'\" \n\r\t" {
			tc.rejected = append(tc.rejected, "a"+string(ch)+"b")
		}
		for _, value := range append(tc.rejected, "", "user$(id)", "a\n") {
			if tc.pattern.MatchString(value) {
				t.Error(value)
			}
		}
	}
}

func TestDomainParts(t *testing.T) {
	for _, url := range []string{"https://app.example.com:443", "https://app.example.com"} {
		if got := SplitURL(url).String(); got != url {
			t.Error(url, got)
		}
	}
	if (URLParts{"https", "app.example.com", "3000", "api/v3"}).String() != "https://app.example.com:3000/api/v3" || SplitURL("http://app.example.com:8080/api?v=1#docs") != (URLParts{"http", "app.example.com", "8080", "/api?v=1#docs"}) || SplitURL("") != (URLParts{Scheme: "https"}) {
		t.Error("segmented domain")
	}
	a, b := "https://example.com", "https://www.example.com"
	for range 2 {
		for _, port := range []int64{8080, 9090} {
			old := map[string]any{a: 8080}
			if port != 8080 {
				old[b] = port
			}
			if domains, out := SplitPorts(a+","+b, old); domains != a+","+b || out[a] != int64(8080) || out[b] != port {
				t.Error(domains, out)
			}
		}
		a, b = b, a
	}
	for _, input := range []string{"https://", "https://," + a} {
		domains, out := SplitPorts(input, map[string]any{"https://": 3000, a: 8080})
		if input == "https://" && (domains != "" || out != nil) || input != "https://" && (domains != a || len(out) != 1 || out[a] != int64(8080)) {
			t.Error(domains, out)
		}
	}
}

func TestDockerRegistryPatterns(t *testing.T) {
	for _, s := range strings.Fields("nginx library/nginx ghcr.io/a/b--c registry.test:5000/web [::ffff:192.0.2.1]:5000/app nginx@sha256") {
		if !ImageNamePattern.MatchString(s) {
			t.Error(s)
		}
	}
	for _, s := range strings.Fields("latest v1.2.3 PR_123 $API_VERSION ${API_VERSION} v${API_VERSION}-alpine ${API_VERSION:-latest} ${API_VERSION-1.27-alpine}") {
		if !ImageTagPattern.MatchString(s) {
			t.Error(s)
		}
	}
	for _, s := range []string{"name$(id)", "name;id", "name\nid", "name|id", "name&&id", "name\x60id\x60", "$", "$1", "$$", "${VERSION", "${VERSION:-$(id)}", "${VERSION:-${OTHER}}", "${VERSION:?missing}", "${VERSION:=latest}"} {
		if ImageNamePattern.MatchString(s) || ImageTagPattern.MatchString(s) {
			t.Error(s)
		}
	}
}
