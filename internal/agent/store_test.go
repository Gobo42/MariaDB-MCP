package agent

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func openStore(dir string, id Identity) (*tokenStore, error) {
	settings := defaultOAuthSettings()
	settings.StateDirectory = dir
	return openConfiguredStore(settings, id)
}

func TestTokenPersistence(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	id := Identity{"owner", "client", "https://example.invalid/mcp"}
	now := time.Now().UTC()
	if e := initStore(dir+"///", id); e != nil {
		t.Fatal(e)
	}
	if e := initStore(dir, id); e == nil {
		t.Fatal("overwritten")
	}
	s, e := openStore(dir, id)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = openStore(dir, id); e == nil {
		t.Fatal("second writer")
	}
	tok, e := s.issue([]string{"tapo:read"}, now)
	if e != nil {
		t.Fatal(e)
	}
	b, _ := os.ReadFile(filepath.Join(dir, "oauth-state.json"))
	if strings.Contains(string(b), tok.AccessToken) || strings.Contains(string(b), tok.RefreshToken) {
		t.Fatal("raw token on disk")
	}
	s.close()
	s, e = openStore(dir, id)
	if e != nil {
		t.Fatal(e)
	}
	defer s.close()
	if _, e = s.access(tok.AccessToken, now); e != nil {
		t.Fatal(e)
	}
	newer, e := s.rotate(tok.RefreshToken, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.rotate(tok.RefreshToken, now); e == nil {
		t.Fatal("replay")
	}
	if _, e = s.access(newer.AccessToken, now); e == nil {
		t.Fatal("family not revoked")
	}
	s.close()
	if _, e = openStore(dir, Identity{"other", "client", id.Resource}); e == nil {
		t.Fatal("identity rebound")
	}
}
func TestStoreFailures(t *testing.T) {
	for _, stage := range []string{"write", "sync", "rename", "directory_sync"} {
		t.Run(stage, func(t *testing.T) {
			dir := t.TempDir()
			os.Chmod(dir, 0700)
			id := Identity{"owner", "client", "https://example.invalid/mcp"}
			if e := initStore(dir, id); e != nil {
				t.Fatal(e)
			}
			s, e := openStore(dir, id)
			if e != nil {
				t.Fatal(e)
			}
			now := time.Now().UTC()
			tok, e := s.issue([]string{"tapo:read"}, now)
			if e != nil {
				t.Fatal(e)
			}
			switch stage {
			case "write":
				s.io.write = func(*os.File, []byte) error { return errPersistence }
			case "sync":
				s.io.sync = func(*os.File) error { return errPersistence }
			case "rename":
				s.io.rename = func(string, string) error { return errPersistence }
			case "directory_sync":
				s.io.syncDir = func(string) error { return errPersistence }
			}
			if _, e = s.rotate(tok.RefreshToken, now); e == nil {
				t.Fatal("acknowledged failed publication")
			}
			if _, e = s.access(tok.AccessToken, now); e == nil {
				t.Fatal("not suspended")
			}
			s.close()
			s, e = openStore(dir, id)
			if e != nil {
				t.Fatal(e)
			}
			s.close()
		})
	}
}
func TestLongRefreshHistory(t *testing.T) {
	cfg := defaultOAuthSettings()
	cfg.StateDirectory = t.TempDir()
	os.Chmod(cfg.StateDirectory, 0700)
	cfg.RefreshTokenLifetimeDays = 180
	id := Identity{"owner", "client", "https://example.invalid/mcp"}
	if err := initStore(cfg.StateDirectory, id); err != nil {
		t.Fatal(err)
	}
	s, err := openConfiguredStore(cfg, id)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	now := time.Now().UTC()
	first, err := s.issue([]string{"inventory:read"}, now)
	if err != nil {
		t.Fatal(err)
	}
	tok := first
	for i := 0; i < 300; i++ {
		now = now.Add(time.Hour)
		tok, err = s.rotate(tok.RefreshToken, now)
		if err != nil || tok.ExpiresIn != 3600 || tok.Scope != first.Scope {
			t.Fatalf("rotation %d: %v", i, err)
		}
	}
	if len(s.snapshot.Records) != 2 || len(s.snapshot.Records[1].Used) != 300 {
		t.Fatal("used hashes should not consume active record slots")
	}
	// Simulate two frequently refreshing clients with more than 1 MiB of history.
	other, err := s.issue([]string{"inventory:read"}, now)
	if err != nil {
		t.Fatal(err)
	}
	snap := s.clone(now)
	for i := range snap.Records {
		r := &snap.Records[i]
		if r.Kind != "refresh" {
			continue
		}
		for n := 0; n < 12000; n++ {
			r.Used = append(r.Used, digest(r.Hash+strconv.Itoa(n)))
		}
	}
	if err = s.publish(snap); err != nil {
		t.Fatal(err)
	}
	s.close()
	s, err = openConfiguredStore(cfg, id)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	if _, err = s.rotate(first.RefreshToken, now); err != errAuth {
		t.Fatal("oldest replay accepted", err)
	}
	s.close()
	s, err = openConfiguredStore(cfg, id)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	if _, err = s.rotate(tok.RefreshToken, now); err != errAuth {
		t.Fatal("replay did not revoke family")
	}
	if _, err = s.access(tok.AccessToken, now); err != errAuth {
		t.Fatal("replayed family access survived")
	}
	if _, err = s.rotate(other.RefreshToken, now); err != nil {
		t.Fatal("unrelated family revoked", err)
	}
}

func TestLegacyRefreshDeadlineAndReplaySurviveUpgrade(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	id := Identity{"owner", "client", "https://example.invalid/mcp"}
	now := time.Now().UTC()
	g := Grant{id, []string{"inventory:read"}, digest("test family"), now.Add(7 * 24 * time.Hour)}
	legacy := snapshot{Version: 1, Identity: id, Records: []record{
		{Hash: digest("old"), Kind: "consumed", Grant: g, Expires: g.FamilyExpires},
		{Hash: digest("current"), Kind: "refresh", Grant: g, Expires: g.FamilyExpires},
	}}
	privateJSON(t, filepath.Join(dir, "oauth-state.json"), legacy)
	cfg := defaultOAuthSettings()
	cfg.StateDirectory = dir
	cfg.RefreshTokenLifetimeDays = 180
	s, err := openConfiguredStore(cfg, id)
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	tok, err := s.rotate("current", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err = s.rotate(tok.RefreshToken, g.FamilyExpires); err != errAuth {
		t.Fatal("extended old grant")
	}
	if _, err = s.rotate("old", now); err != errAuth {
		t.Fatal("legacy replay accepted")
	}
	if _, err = s.access(tok.AccessToken, now); err != errAuth {
		t.Fatal("legacy replay did not revoke family")
	}
}

func TestTokenExpiryAndCapacity(t *testing.T) {
	dir := t.TempDir()
	os.Chmod(dir, 0700)
	id := Identity{"owner", "client", "https://example.invalid/mcp"}
	if e := initStore(dir, id); e != nil {
		t.Fatal(e)
	}
	s, e := openStore(dir, id)
	if e != nil {
		t.Fatal(e)
	}
	defer s.close()
	now := time.Now().UTC()
	tok, e := s.issue([]string{"tapo:read"}, now)
	if e != nil {
		t.Fatal(e)
	}
	if _, e = s.access(tok.AccessToken, now.Add(time.Hour)); e == nil {
		t.Fatal("expired access")
	}
	if _, e = s.rotate(tok.RefreshToken, now.Add(7*24*time.Hour)); e == nil {
		t.Fatal("expired refresh")
	}
	for i := 1; i < 128; i++ {
		if _, e = s.issue([]string{"tapo:read"}, now); e != nil {
			t.Fatal(e)
		}
	}
	before, _ := os.ReadFile(filepath.Join(dir, "oauth-state.json"))
	if _, e = s.issue([]string{"tapo:read"}, now); e == nil {
		t.Fatal("capacity")
	}
	after, _ := os.ReadFile(filepath.Join(dir, "oauth-state.json"))
	if string(before) != string(after) {
		t.Fatal("capacity altered snapshot")
	}
	if _, e = s.access(tok.AccessToken, now); e != nil {
		t.Fatal("capacity broke existing grant")
	}
}
