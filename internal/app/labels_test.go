package app

import (
	"encoding/base64"
	"testing"
)

func TestLabelEncoding(t *testing.T) {
	for _, want := range []string{"", "foo=", "traefik.enable=true", "traefik.enable=true\ncom.example.version=1"} {
		encoded := want
		for range 3 {
			encoded = base64.StdEncoding.EncodeToString([]byte(encoded))
			if got, ok := DecodeLabels(encoded); !ok || got != want {
				t.Error(encoded, got)
			}
		}
	}
	for _, raw := range []string{"traefik.enable=true", "/w=="} {
		if _, ok := DecodeLabels(raw); ok {
			t.Error(raw)
		}
	}
}
