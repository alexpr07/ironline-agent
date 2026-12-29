package main

import (
	"context"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestSystemIntegrityBatchRedactsPathsAndKeepsQueuesIndependent(t *testing.T) {
	root := t.TempDir()
	if resolved, err := filepath.EvalSymlinks(root); err == nil {
		root = resolved
	}
	folders := make([]string, len(systemIntegrityRoots))
	for i, path := range systemIntegrityRoots {
		folders[i] = filepath.Join(root, filepath.Base(path))
		if err := os.Mkdir(folders[i], 0700); err != nil {
			t.Fatal(err)
		}
	}
	folders[2] = filepath.Join(root, "missing-ssh", "sshd_config")
	systemPath := filepath.Join(root, "system-state.json")
	openSystem := func() *integrityState {
		state := loadIntegrity(systemPath, "fixture", folders)
		state.optionalParents = true
		return state
	}
	system := openSystem()
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(system.scan(context.Background()))
	must(os.Mkdir(filepath.Dir(folders[2]), 0700))
	for i, folder := range folders {
		file := folder
		if i != 2 {
			file = filepath.Join(folder, "private-name.conf")
		}
		must(os.WriteFile(file, []byte("synthetic contents"), 0600))
	}
	must(system.scan(context.Background()))
	system = openSystem()
	custom := loadIntegrity(filepath.Join(root, "custom-state.json"), "fixture", nil)
	for range 8 {
		custom.disk.Pending = append(custom.disk.Pending, integrityEvent{ID: hex.EncodeToString(randBytes()), Path: "root-1/own.conf", Change: "modified"})
	}
	critical := []integrityEvent{{ID: "critical-a", Path: "system/etc", Change: "moved"}, {ID: "critical-b", Path: "system/var", Change: "missing"}}
	raw := system.pending()
	batch, nc, ns := batchIntegrity(critical, system, custom)
	if len(batch) != 8 || nc != 2 || ns != 4 || !slices.Equal(batch[:nc], critical) || !slices.Equal(batch[nc+ns:], custom.pending()[:2]) {
		t.Fatalf("bad batch priority: %d critical, %d system: %+v", nc, ns, batch)
	}
	repeated, _, _ := batchIntegrity(critical, system, custom)
	if !slices.Equal(batch, repeated) || !slices.Equal(raw, system.pending()) {
		t.Fatal("batch construction changed pending events")
	}
	seen := map[string]bool{}
	check := func(events, pending []integrityEvent) {
		t.Helper()
		for i, event := range events {
			tail := strings.TrimPrefix(event.Path, "system-config/")
			index := pending[i].Path[5] - '1'
			if event.Path == tail || tail != systemIntegrityLabels[index] || event.ID != pending[i].ID || event.Change != "created" {
				t.Fatalf("unsafe system event: %+v", event)
			}
			seen[tail] = true
		}
	}
	check(batch[nc:nc+ns], raw)
	must(system.acknowledge(batch[nc : nc+ns]))
	must(custom.acknowledge(batch[nc+ns:]))
	system = openSystem()
	batch, nc, ns = batchIntegrity(nil, system, custom)
	if nc != 0 || ns != 3 || len(batch) != 8 || !slices.Equal(system.pending(), raw[4:]) {
		t.Fatalf("acknowledged ids reappeared or custom events starved: %+v", batch)
	}
	check(batch[:ns], raw[4:])
	if len(seen) != len(systemIntegrityLabels) {
		t.Fatalf("incorrect labels: %v", seen)
	}
	must(system.acknowledge(batch[:ns]))
	if len(openSystem().pending()) != 0 {
		t.Fatal("system acknowledgement did not survive restart")
	}
	batch, _, ns = batchIntegrity(nil, nil, custom)
	if ns != 0 || !slices.Equal(batch, custom.pending()) {
		t.Fatal("disabled system watch affected custom queue")
	}
}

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
