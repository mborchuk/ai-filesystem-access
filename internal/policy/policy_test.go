package policy

import (
	"slices"
	"testing"

	"github.com/mborchuk/ai-filesystem-access/internal/config"
)

func TestProfiles(t *testing.T) {
	ro := ProfileOperations(config.AccessReadOnly, nil)
	for _, op := range []Operation{OpWrite, OpCreateFile, OpDelete, OpMove, OpCopy, OpChmod} {
		if slices.Contains(ro, op) {
			t.Errorf("read_only grants %s", op)
		}
	}
	nd := ProfileOperations(config.AccessReadWriteNoDelete, nil)
	if slices.Contains(nd, OpDelete) || slices.Contains(nd, OpMove) || !slices.Contains(nd, OpWrite) {
		t.Errorf("no_delete: %v", nd)
	}
	rw := ProfileOperations(config.AccessReadWrite, nil)
	if !slices.Contains(rw, OpDelete) || slices.Contains(rw, OpChmod) {
		t.Errorf("read_write: %v", rw)
	}
	if ProfileOperations(config.AccessDeny, nil) != nil {
		t.Error("deny grants operations")
	}
	for _, a := range config.ValidAccess {
		if slices.Contains(ProfileOperations(a, nil), OpChmod) {
			t.Errorf("%s grants chmod", a)
		}
	}
}

func TestSensitiveMatcher(t *testing.T) {
	m := NewSensitiveMatcher(config.Sensitive{})
	yes := [][]string{
		{"home", "u", ".ssh", "config"}, {"p", ".env"}, {"p", ".ENV.production"}, {"p", "prod.env"}, {"k", "server.pem"},
		{"u", "Library", "Keychains", "login.keychain-db"}, {"u", ".config", "gcloud", "x.json"}, {"u", ".aws", "credentials"},
		{"u", "Library", "Application Support", "Google", "Chrome", "Default", "Login Data"}, {"etc", "shadow"},
	}
	for _, n := range yes {
		if len(m.Match(n)) == 0 {
			t.Errorf("%v not sensitive", n)
		}
	}
	no := [][]string{{"p", ".env.example"}, {"p", "main.go"}, {"p", "environment.md"}, {"u", ".ssh-notes.txt"}, {"u", ".config", "nvim", "init.lua"}}
	for _, n := range no {
		if h := m.Match(n); len(h) != 0 {
			t.Errorf("%v flagged: %v", n, h)
		}
	}
	// .ssh/id_rsa.pub is still inside .ssh (exception applies only to the leaf pattern).
	if len(m.Match([]string{"u", ".ssh", "id_rsa.pub"})) == 0 {
		t.Error(".ssh/id_rsa.pub should remain protected by .ssh")
	}
}

func TestGranted(t *testing.T) {
	m := NewSensitiveMatcher(config.Sensitive{})
	env := m.MatchHits([]string{"p", ".env"})
	if !Granted(env, []string{".env"}) {
		t.Error(".env grant should cover .env (incl. overlapping *.env)")
	}
	local := m.MatchHits([]string{"p", ".env.local"})
	if Granted(local, []string{".env"}) {
		t.Error(".env grant must not cover .env.local")
	}
	if Granted(env, []string{"*"}) || Granted(env, []string{"**"}) {
		t.Error("wildcard grant accepted")
	}
}
