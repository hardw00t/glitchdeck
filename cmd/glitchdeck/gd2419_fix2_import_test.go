package main

import (
	"encoding/json"
	"reflect"
	"testing"

	"github.com/hardw00t/glitchdeck/internal/execrun"
)

func TestGD2419Fix2ImportedBearerDiffLines(t *testing.T) {
	credential := "example" + "-opaque"
	header := "Authorization: Bearer " + credential
	proxyHeader := "Proxy-Authorization: Bearer " + credential
	added := "+" + header
	removed := "@@ -1 +1 @@\r\n-" + proxyHeader + "\r\n unchanged"
	safe := "+X-Authorization: Bearer not-a-credential"
	data, err := json.Marshal(execrun.Envelope{
		Diff:                 []string{header, added, removed, safe},
		SigningSecretMissing: map[string]uint64{added: 1, removed: 2, "Authorization": 1},
	})
	if err != nil {
		t.Fatal(err)
	}
	var report execrun.Envelope
	if err := decodeImportedReport(data, &report); err != nil {
		t.Fatal(err)
	}
	if want := []string{"[redacted]", "[redacted]", "[redacted]", safe}; !reflect.DeepEqual(report.Diff, want) {
		t.Error("imported diff did not redact only the authorization headers")
	}
	if want := map[string]uint64{"[redacted]": 3, "Authorization": 1}; !reflect.DeepEqual(report.SigningSecretMissing, want) {
		t.Error("imported signing counts did not combine the redacted entries")
	}
}

func TestGD2419Fix2ImportedAuthorizationMapValues(t *testing.T) {
	credential := "example" + "-opaque"
	data, err := json.Marshal(execrun.Envelope{
		FaultsTriggered: []any{map[string]any{"replays": map[string]any{
			"missing_signing_env": map[string]any{"Authorization": float64(2)},
		}}},
		Error: map[string]any{
			"headers": map[string]any{
				"aUtHoRiZaTiOn":       "Bearer " + credential,
				"PROXY-authorization": []any{"Basic " + credential, []any{credential}, map[string]any{"opaque": credential}},
				"Content-Type":        []string{"application/json"},
				"X-Authorization":     "public",
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	var report execrun.Envelope
	if err := decodeImportedReport(data, &report); err != nil {
		t.Fatal(err)
	}
	want := map[string]any{
		"headers": map[string]any{
			"aUtHoRiZaTiOn":       "[redacted]",
			"PROXY-authorization": []any{"[redacted]", []any{"[redacted]"}, "[redacted]"},
			"Content-Type":        []any{"application/json"},
			"X-Authorization":     "public",
		},
	}
	if !reflect.DeepEqual(report.Error, want) {
		t.Error("imported headers did not redact authorization values while preserving arrays and siblings")
	}
	wantFaults := []any{map[string]any{"replays": map[string]any{
		"missing_signing_env": map[string]any{"Authorization": float64(2)},
	}}}
	if !reflect.DeepEqual(report.FaultsTriggered, wantFaults) {
		t.Error("authorization header screening changed a replay signing count")
	}
}

func TestGD2419Fix2ImportedProxyAuthority(t *testing.T) {
	for _, tc := range []struct{ name, input, want string }{
		{"SOCKS proxy", "SOCKS5://" + "user:" + "pass" + "@192.0.2.1:01080/path?x=y#fragment", "socks5://192.0.2.1:01080"},
		{"SOCKS IPv6", "socks5h://[2001:db8::1]:65535/", "socks5h://[2001:db8::1]:65535"},
		{"IPv6 no port", "http://[2001:db8::8080]", "http://[2001:db8::8080]"},
		{"IPv6 with zone", "socks5://[2001:db8::1%25loop]:1080", "socks5://[2001:db8::1%25loop]:1080"},
		{"IPv6 zone with colon", "socks5://[2001:db8::1%25loop:opaque]:1080", ""},
		{"prefix before opening bracket", "socks5://192.0.2.1[2001:db8::1]:1080", ""},
		{"unbracketed IPv6", "socks5://2001:db8::1:1080", ""},
		{"unbracketed repeated port", "socks5://192.0.2.1:1080:80", ""},
		{"invalid bracket literal", "socks5://[192.0.2.1:malformed]:1080", ""},
		{"bracketed IPv4", "socks5://[192.0.2.1]:1080", ""},
		{"port zero", "socks5://192.0.2.1:0", ""},
		{"port overflow", "socks5://[2001:db8::1]:65536", ""},
		{"explicit empty port", "socks5://[2001:db8::1]:", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := json.Marshal(execrun.Envelope{Exec: &execrun.Exec{ProxyURL: tc.input}})
			if err != nil {
				t.Fatal(err)
			}
			var report execrun.Envelope
			if err := decodeImportedReport(data, &report); err != nil {
				t.Fatal(err)
			}
			if report.Exec.ProxyURL != tc.want {
				t.Errorf("normalized proxy URL = %q, want %q", report.Exec.ProxyURL, tc.want)
			}
		})
	}
}
