package app

import (
	"encoding/base64"
	"strings"
	"unicode/utf8"
)

// DecodeLabels accepts older rows whose labels were encoded more than once.
// Keep the last valid label text, since a line like "foo=" also looks like base64.
func DecodeLabels(value string) (string, bool) {
	b, err := base64.StdEncoding.DecodeString(value)
	if err != nil || !utf8.Valid(b) {
		return "", false
	}
	labels := string(b)
	for len(b) > 0 {
		b, err = base64.StdEncoding.DecodeString(string(b))
		if err != nil || !utf8.Valid(b) {
			break
		}
		valid := true
		for _, line := range strings.FieldsFunc(string(b), func(r rune) bool { return r == '\n' || r == '\r' }) {
			if strings.IndexByte(line, '=') < 1 {
				valid = false
				break
			}
		}
		if valid {
			labels = string(b)
		}
	}
	return labels, true
}
