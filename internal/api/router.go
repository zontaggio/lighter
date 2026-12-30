package api

import (
	"net/url"
	"slices"
	"strings"
)

type route struct {
	method   string
	parts    []string // "{name}" matches one segment, "{name...}" the rest
	ability  []string
	run      Handler
	noAuth   bool
	anyState bool // also while the API is disabled
	ui       bool // only for the pages of this program
	when     UseWhen
}

// router picks the first registered route that fits, as Laravel does. Routes are grouped by their first segment.
type router struct{ groups map[string][]*route }

func (r *router) add(rt *route) {
	if r.groups == nil {
		r.groups = map[string][]*route{}
	}
	r.groups[rt.parts[0]] = append(r.groups[rt.parts[0]], rt)
}

func (rt *route) match(path []string) map[string]string {
	params := map[string]string{}
	for i, p := range rt.parts {
		if rest, ok := strings.CutSuffix(p, "...}"); ok {
			params[rest[1:]] = strings.Join(path[min(i, len(path)):], "/")
			return params
		}
		if i >= len(path) {
			return nil
		}
		if p[0] == '{' {
			params[p[1:len(p)-1]] = path[i]
		} else if p != path[i] {
			return nil
		}
	}
	if len(path) != len(rt.parts) {
		return nil
	}
	return params
}

// find returns the route, or the methods that the path has when only the method is wrong.
func (r *router) find(method, path string) (*route, map[string]string, []string) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	for i, p := range parts {
		if strings.Contains(p, "%") {
			if u, err := url.PathUnescape(p); err == nil {
				parts[i] = u
			}
		}
	}
	var allow []string
	for _, rt := range r.groups[parts[0]] {
		if params := rt.match(parts); params != nil {
			if rt.method == method || method == "HEAD" && rt.method == "GET" {
				return rt, params, nil
			}
			if !slices.Contains(allow, rt.method) {
				allow = append(allow, rt.method)
			}
		}
	}
	return nil, nil, allow
}

// Actions lists all endpoints. Those of the interface start with /api/ui, the others with /api/v1.
func (s *Server) Actions(yield func(method, path string) bool) {
	for _, group := range s.routes.groups {
		for _, rt := range group {
			path := "/api/v1/"
			if rt.ui {
				path = "/api/"
			}
			if !yield(rt.method, path+strings.Join(rt.parts, "/")) {
				return
			}
		}
	}
}
