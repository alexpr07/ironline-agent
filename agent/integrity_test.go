package main

import (
	"context"
	"os"
	"path/filepath"
	"testing"
)

func TestIntegrityRestartChangesAndIncompleteWalk(t *testing.T) {
	state := filepath.Join(t.TempDir(), "integrity.json")
	root := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	path := func(name string) string { return filepath.Join(root, name) }
	write := func(name, body string) {
		t.Helper()
		if err := os.WriteFile(path(name), []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write("modified.conf", "before")
	write("removed.conf", "before")
	s := loadIntegrity(state, "fixture", []string{root})
	if err := s.scan(context.Background()); err != nil || len(s.pending()) != 0 {
		t.Fatalf("first complete scan must establish a baseline: %v", err)
	}
	s = loadIntegrity(state, "fixture", []string{root})
	write("modified.conf", "after")
	write("created.conf", "new")
	if err := os.Remove(path("removed.conf")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(path("created.conf"), path("skipped")); err != nil {
		t.Logf("symlink fixture unavailable: %v", err)
	}
	write("over-limit", "")
	if err := os.Truncate(path("over-limit"), integrityFileLimit+1); err != nil {
		t.Fatal(err)
	}
	if err := s.scan(context.Background()); err == nil || len(s.pending()) != 0 {
		t.Fatal("incomplete walk must not emit changes")
	}
	if err := os.Remove(path("over-limit")); err != nil {
		t.Fatal(err)
	}
	if err := s.scan(context.Background()); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"root-1/modified.conf": "modified", "root-1/removed.conf": "deleted", "root-1/created.conf": "created"}
	pending := s.pending()
	if len(pending) != len(want) {
		t.Fatalf("changes %v", pending)
	}
	for _, item := range pending {
		if want[item.Path] != item.Change || len(item.ID) != 32 {
			t.Errorf("unexpected change: %v", item)
		}
		delete(want, item.Path)
	}
	s = loadIntegrity(state, "fixture", []string{root})
	if out := s.pending(); len(out) != 3 || out[0] != pending[0] {
		t.Fatalf("pending IDs not durable: %v", out)
	}
	if err := s.acknowledge(pending); err != nil {
		t.Fatal(err)
	}
	if len(loadIntegrity(state, "fixture", []string{root}).pending()) != 0 {
		t.Fatal("acknowledged changes returned after restart")
	}
	if len(loadIntegrity(state, "other enrollment", []string{root}).disk.Files) != 0 {
		t.Fatal("snapshot crossed enrollment")
	}
}
