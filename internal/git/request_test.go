package git

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/zontaggio/lighter/internal/apptest"
)

type roundTrip func(*http.Request) (*http.Response, error)

func (f roundTrip) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestSourceRequests(t *testing.T) {
	a := apptest.New(t)
	for _, tc := range []struct {
		at, to   string
		requests int
		ok       bool
	}{
		{"https://git.example", "/renamed", 2, true},
		{"https://git.example", "https://git.example/repo", 2, true},
		{"https://git.example", "http://git.example/repo", 1, false},
		{"https://git.example", "https://git.example:4433/", 1, false},
		{"https://git.example", "https://other.example/", 1, false},
		{"https://git.example", "/loop", 6, false},
		{"https://192.168.10.1", "/repo", 2, true},
	} {
		calls := 0
		a.HTTP = &http.Client{Transport: roundTrip(func(r *http.Request) (*http.Response, error) {
			calls++
			data, _ := io.ReadAll(r.Body)
			if r.Method != "POST" || string(data) != `{"action":"deploy"}` || r.Header.Get("Authorization") != "Bearer fixture" {
				t.Fatal("changed request", tc)
			}
			res := &http.Response{StatusCode: 200, Header: http.Header{}, Body: io.NopCloser(strings.NewReader("{}")), Request: r}
			if calls == 1 || tc.to == "/loop" {
				res.StatusCode = 301
				res.Header.Set("Location", tc.to)
			}
			return res, nil
		})}
		_, err := Request(t.Context(), a, "POST", tc.at, "fixture", map[string]string{"action": "deploy"})
		if calls != tc.requests || (err == nil) != tc.ok {
			t.Error(tc, calls, err)
		}
	}
	a.HTTP = apptest.HTTP(func(r *http.Request) (int, string) { t.Fatal("unsafe request", r.URL); return 500, "" })
	for _, host := range strings.Fields("localhost metadata.google.internal 127.0.0.1 0.0.0.0 224.0.0.1 169.254.169.254 [::1] [fe80::1] [::ffff:169.254.169.254] 100.100.100.200 [::ffff:100.100.100.200] 168.63.129.16 [fd00:ec2::254] [fd00:ec2::23] [fd20:ce::254] [fd00:c1::a9fe:a9fe] [fd00:42::42] [fd00:a9fe:a9fe::1]") {
		if _, err := Request(t.Context(), a, "POST", "https://"+host+"/", "fixture", nil); err == nil {
			t.Error(host)
		}
	}
}
