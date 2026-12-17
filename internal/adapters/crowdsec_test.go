package adapters_test

import (
	"testing"

	"github.com/diepeterpan/cairnwall/internal/adapters"
)

func TestLocalLAPIHostPort(t *testing.T) {
	cases := []struct {
		in   string
		want string
	}{
		{"127.0.0.1:8080", "127.0.0.1:8080"},
		{"0.0.0.0:8080", "127.0.0.1:8080"},
		{"0.0.0.0:8085", "127.0.0.1:8085"},
		{"[::]:8080", "127.0.0.1:8080"},
		{"10.0.0.10:8080", "10.0.0.10:8080"},
		{"", "127.0.0.1:8080"},
	}
	for _, tc := range cases {
		if got := adapters.LocalLAPIHostPort(tc.in); got != tc.want {
			t.Errorf("LocalLAPIHostPort(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestValidateCrowdSecBouncerName(t *testing.T) {
	if err := adapters.ValidateCrowdSecBouncerName("openwrt-router"); err != nil {
		t.Fatalf("expected valid name, got %v", err)
	}
	for _, bad := range []string{"", "bad name", "-leading", "a;rm -rf /", "foo/bar"} {
		if err := adapters.ValidateCrowdSecBouncerName(bad); err == nil {
			t.Errorf("expected error for %q, got nil", bad)
		}
	}
	if err := adapters.DeleteCrowdSecBouncer("cairnwall-firewall-bouncer"); err == nil {
		t.Fatal("expected DeleteCrowdSecBouncer to protect cairnwall-firewall-bouncer")
	}
	if err := adapters.DeleteCrowdSecBouncer("FirewallBouncer-rtasJoh3DFbZGNpbxAvxAQ4VBNQh79yS"); err == nil {
		t.Fatal("expected DeleteCrowdSecBouncer to protect FirewallBouncer-*")
	}
}

func TestParseCrowdSecBouncersJSON(t *testing.T) {
	raw := []byte(`[
		{"name":"FirewallBouncer-abc","ip_address":"127.0.0.1","revoked":false,"type":"crowdsec-firewall-bouncer","last_pull":"2026-12-16T10:00:00Z","version":"v0.0.31"},
		{"name":"openwrt-router","ip_address":"10.0.0.1","revoked":true,"type":"cs-firewall-bouncer","last_pull":"2026-12-16T10:05:00Z","version":"v0.0.31"}
	]`)
	got := adapters.ParseCrowdSecBouncersJSON(raw)
	if len(got) != 2 {
		t.Fatalf("expected 2 bouncers, got %d", len(got))
	}
	if got[0].Name != "FirewallBouncer-abc" || !got[0].Valid {
		t.Fatalf("expected bouncer[0] valid=true when revoked=false, got %+v", got[0])
	}
	if got[1].Name != "openwrt-router" || got[1].IpAddress != "10.0.0.1" || got[1].Valid {
		t.Fatalf("expected bouncer[1] valid=false when revoked=true, got %+v", got[1])
	}
}
