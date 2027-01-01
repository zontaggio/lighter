package env

import (
	"crypto/hmac"
	"crypto/md5"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"slices"
	"strings"

	"github.com/zontaggio/lighter/internal/app"
	"github.com/zontaggio/lighter/internal/doc"
	"github.com/zontaggio/lighter/internal/store"
)

// ConfigurationChanged compares the last deployed configuration, including non-preview
// values in the order used by the original models. Upgrade matching legacy hashes.
func ConfigurationChanged(a *app.App, r *store.Row, config string, save bool) bool {
	values := doc.New()
	for i, v := range a.DB.All("environment_variables", "resourceable_type = ? AND resourceable_id = ? AND is_preview = 0 ORDER BY id", app.Class(r.T.Name), r.ID()) {
		values.Set(store.String(i), doc.New("value", v.Get("value")))
	}
	keys := values.Keys()
	slices.SortStableFunc(keys, func(x, y string) int { return strings.Compare(values.Map(x).Str("value"), values.Map(y).Str("value")) })
	sorted := doc.New()
	ordered := true
	for i, k := range keys {
		sorted.Set(k, values.Get(k))
		ordered = ordered && k == store.String(i)
	}
	vars := ConfigJSON(sorted)
	if ordered && len(keys) > 0 {
		list := make([]any, 0, len(keys))
		for _, k := range keys {
			list = append(list, values.Get(k))
		}
		vars = ConfigJSON(list)
	}
	data := []byte(config + vars)
	mac := hmac.New(sha256.New, []byte(a.AppKey))
	mac.Write(data)
	hash := hex.EncodeToString(mac.Sum(nil))
	old := r.Str("config_hash")
	if hash == old {
		return false
	}
	legacy := md5.Sum(data)
	changed := old != hex.EncodeToString(legacy[:])
	if save || !changed {
		a.DB.Update(r, map[string]any{"config_hash": hash})
	}
	return changed
}

func ConfigJSON(m any) string {
	b, _ := json.Marshal(m)
	if string(b) == "{}" {
		return "[]"
	}
	return strings.ReplaceAll(string(b), "/", `\/`)
}
