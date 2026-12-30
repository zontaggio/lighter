package apptest

// PathSample fills a parameter of a route for tests of the router. No row has these values.
func PathSample(param string) string {
	switch param {
	case "{$}":
		return ""
	case "{id}", "{activity}", "{pr}", "{user_id}", "{team_id}":
		return "17"
	case "{provider}":
		return "github"
	}
	return "sample"
}
