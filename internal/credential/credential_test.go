package credential

import "testing"

func TestReferenceAndReplayPolicy(t *testing.T) {
	for _, name := range []string{"secret.token", "cfg.user"} {
		if !IsServerRef(name, false) {
			t.Fatalf("vault ref rejected: %q", name)
		}
	}
	for _, name := range []string{"HEADER.Authorization", "cookie.sid"} {
		if IsServerRef(name, false) || !IsServerRef(name, true) {
			t.Fatalf("transport ref boundary: %q", name)
		}
	}
	if !IsCookieJarRef("Header.Cookie") || IsCookieJarRef("header.authorization") {
		t.Fatal("cookie jar binding")
	}
	if !ValidName("fixture_1") || ValidName("fixture-token") {
		t.Fatal("configuration name policy")
	}
	headers, creds := SanitizeHeaders(map[string]string{"Host": "example.com", "Authorization": "fixture", "Content-Type": "application/json", "Sec-Fetch-Site": "same-origin"})
	if len(headers) != 1 || headers["Content-Type"] != "application/json" || len(creds) != 1 || creds[0] != "authorization" {
		t.Fatalf("replay policy: %#v %#v", headers, creds)
	}
	if !ShouldDropHeader("HOST") || ShouldDropHeader("Content-Type") {
		t.Fatal("immutable drop policy")
	}
}

func TestApplyDefaultSchemeAndOrigin(t *testing.T) {
	cases := []struct {
		in         string
		wantScheme string
		wantOrigin string
	}{
		{"10.0.1.5:8080/api", "http://10.0.1.5:8080/api", "http://10.0.1.5:8080"},
		{"192.168.1.10", "http://192.168.1.10", "http://192.168.1.10"},
		{"localhost:3000", "http://localhost:3000", "http://localhost:3000"},
		{"127.0.0.1", "http://127.0.0.1", "http://127.0.0.1"},
		{"dev.internal:8080", "http://dev.internal:8080", "http://dev.internal:8080"},
		{"sql.example.com", "https://sql.example.com", "https://sql.example.com"},
		{"http://app.example.com/path", "http://app.example.com/path", "http://app.example.com"},
		{"https://10.0.1.5:8443/path", "https://10.0.1.5:8443/path", "https://10.0.1.5:8443"},
	}
	for _, tc := range cases {
		if got := ApplyDefaultScheme(tc.in); got != tc.wantScheme {
			t.Fatalf("ApplyDefaultScheme(%q) = %q, want %q", tc.in, got, tc.wantScheme)
		}
		if got := Origin(tc.in); got != tc.wantOrigin {
			t.Fatalf("Origin(%q) = %q, want %q", tc.in, got, tc.wantOrigin)
		}
	}
}
