package main

import (
	"bytes"
	"context"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

func TestLocalMoveDestinationIsOptionalAndRequiresOriginalDirectory(t *testing.T) {
	root := t.TempDir()
	original, dest := filepath.Join(root, "etc"), filepath.Join(root, "relocated")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Mkdir(original, 0700))
	fd, err := syscall.Open(root, directoryFD, 0)
	must(err)
	defer syscall.Close(fd)
	state := loadCritical(filepath.Join(t.TempDir(), "critical.json"), "fixture")
	pins := make(map[string]int)
	defer func() {
		for _, pin := range pins {
			syscall.Close(pin)
		}
	}()
	must(state.reconcile(fd, nil, false, true, pins))
	id, pin := state.disk.Directories["etc"].Original, pins["etc"]
	state.moveRoot = root
	if state.moveDestination("etc", id, pin) != "" {
		t.Fatal("original path is not a destination")
	}
	must(os.Rename(original, dest))
	state.moveRoot = ""
	if state.moveDestination("etc", id, pin) != "" {
		t.Fatal("destination disclosed with opt-in disabled")
	}
	state.moveRoot = root
	if got := state.moveDestination("etc", id, pin); got != dest {
		t.Fatalf("expected verified destination, got %q", got)
	}
	if state.moveDestination("etc", directoryIdentity{id.Dev, id.Ino + 1}, pin) != "" ||
		state.moveDestination("etc", id, -1) != "" {
		t.Fatal("destination accepted without matching inode or valid pin")
	}
	var output bytes.Buffer
	writer := log.Writer()
	log.SetOutput(&output)
	defer log.SetOutput(writer)
	must(state.reconcile(fd, map[string]string{"etc": "moved"}, false, true, pins))
	must(state.reconcile(fd, nil, false, true, pins))
	if strings.Count(output.String(), "now visible at") != 1 || !strings.Contains(output.String(), "now visible at \""+dest+"\"") {
		t.Fatalf("unexpected diagnostic output: %s", &output)
	}
	if pending := state.pending(); len(pending) != 1 || pending[0].Path != "system/etc" || pending[0].Change != "moved" {
		t.Fatalf("unexpected telemetry: %+v", pending)
	}
	must(os.Remove(dest))
	must(os.Mkdir(dest, 0700))
	if state.moveDestination("etc", id, pin) != "" {
		t.Fatal("deleted pinned directory accepted after replacement")
	}
}

func TestCriticalDirectoriesPersistOriginalAndQueue(t *testing.T) {
	root, path := t.TempDir(), filepath.Join(t.TempDir(), "critical.json")
	dir := func(name string) string { return filepath.Join(root, name) }
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.Mkdir(dir("etc"), 0700))
	must(os.Mkdir(dir("var"), 0700))
	rootFD, err := syscall.Open(root, directoryFD, 0)
	must(err)
	defer syscall.Close(rootFD)
	pins := make(map[string]int)
	defer func() {
		for _, fd := range pins {
			syscall.Close(fd)
		}
	}()
	s := loadCritical(path, "original")
	scan := func(hints map[string]string, lost, watched bool) {
		must(s.reconcile(rootFD, hints, lost, watched, pins))
	}
	scan(nil, false, true)
	if len(s.pending()) != 0 {
		t.Fatal("optional absent directories are not failures")
	}
	must(os.Rename(dir("etc"), dir("relocated")))
	must(os.Remove(dir("var")))
	scan(map[string]string{"etc": "moved", "var": "deleted"}, false, true)
	first := s.pending()
	if len(first) != 2 || first[0].Change != "moved" || first[1].Change != "deleted" {
		t.Fatalf("unexpected events: %+v", first)
	}
	must(os.Mkdir(dir("etc"), 0700))
	must(os.Mkdir(dir("var"), 0700))
	s = loadCritical(path, "original")
	if !slices.Equal(first, s.pending()) {
		t.Fatal("pending event IDs changed after restart")
	}
	scan(nil, false, true)
	replaced := s.pending()
	if len(replaced) != 4 || replaced[2].Change != "replaced" || replaced[3].Change != "replaced" {
		t.Fatalf("new inode mistaken for restoration: %+v", replaced)
	}
	must(s.acknowledge(first))
	must(s.acknowledge(first))
	if !slices.Equal(s.pending(), replaced[2:]) {
		t.Fatal("ack removed unrelated events")
	}
	must(os.Remove(dir("etc")))
	must(os.Rename(dir("relocated"), dir("etc")))
	scan(nil, false, true)
	scan(nil, false, true)
	after := s.pending()
	if len(after) != 3 || after[2].Path != "system/etc" || after[2].Change != "restored" ||
		!regexp.MustCompile(`^[a-f0-9]{32}$`).MatchString(after[2].ID) {
		t.Fatalf("original inode did not restore: %+v", after)
	}
	must(s.acknowledge(after))
	must(os.Rename(dir("etc"), dir("relocated")))
	scan(nil, false, true)
	scan(nil, true, false)
	scan(nil, false, false)
	if pending := s.pending(); len(pending) != 3 || pending[0].Change != "missing" ||
		pending[1].Change != "watch_lost" || pending[2].Change != "watch_lost" {
		t.Fatalf("gap or missing path status: %+v", pending)
	}
	if len(loadCritical(path, "new-enrollment").pending()) != 0 {
		t.Fatal("old enrollment events leaked")
	}
}

func TestCriticalDirectoryWatchCancellation(t *testing.T) {
	root := t.TempDir()
	etc := filepath.Join(root, "etc")
	if err := os.Mkdir(etc, 0700); err != nil {
		t.Fatal(err)
	}
	s := loadCritical(filepath.Join(t.TempDir(), "watch.json"), "fixture")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var active atomic.Bool
	active.Store(true)
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.watch(ctx, root, active.Load, 15*time.Millisecond)
	}()
	wait := func(ready func() bool) {
		t.Helper()
		for stop := time.Now().Add(3 * time.Second); time.Now().Before(stop); {
			if ready() {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
		t.Fatal("watch did not reach expected state")
	}
	wait(func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		row, ok := s.disk.Directories["etc"]
		return ok && !row.Lost
	})
	if err := os.Mkdir(filepath.Join(root, "unrelated"), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(etc, filepath.Join(root, "elsewhere")); err != nil {
		t.Fatal(err)
	}
	wait(func() bool { return len(s.pending()) > 0 })
	if pending := s.pending(); len(pending) != 1 || pending[0].Change != "moved" || pending[0].Path != "system/etc" {
		t.Fatalf("wrong inotify signal: %+v", pending)
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("watch did not cancel")
	}
}

func TestCriticalDirectoryVarMoveReportsWhileStateIsUnavailable(t *testing.T) {
	root := t.TempDir()
	varDir := filepath.Join(root, "var")
	movedVar := filepath.Join(root, "moved-var")
	stateDir := filepath.Join(varDir, "lib", "ironline")
	statePath := filepath.Join(stateDir, "critical.json")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.MkdirAll(stateDir, 0700))
	rootFD, err := syscall.Open(root, directoryFD, 0)
	must(err)
	defer syscall.Close(rootFD)
	pins := make(map[string]int)
	defer func() {
		for _, fd := range pins {
			syscall.Close(fd)
		}
	}()
	s := loadCritical(statePath, "fixture")
	reconcile := func(hints map[string]string) error { return s.reconcile(rootFD, hints, false, true, pins) }
	must(reconcile(nil))
	baseline := s.disk.Directories["var"].Original
	if baseline.Ino == 0 || s.dirty {
		t.Fatal("baseline was not persisted")
	}
	must(os.Rename(varDir, movedVar))
	if err := reconcile(map[string]string{"var": "moved"}); !os.IsNotExist(err) {
		t.Fatalf("expected state-directory loss, got %v", err)
	}
	moved := s.pending()
	if len(moved) != 1 || moved[0].Path != "system/var" || moved[0].Change != "moved" || !s.dirty {
		t.Fatalf("movement was not retained in memory: %+v", moved)
	}
	if err := reconcile(nil); !os.IsNotExist(err) || !slices.Equal(moved, s.pending()) {
		t.Fatalf("reconcile did not retry or duplicated the event: %v, %+v", err, s.pending())
	}
	if err := s.acknowledge(moved); !os.IsNotExist(err) || len(s.pending()) != 0 || !s.dirty {
		t.Fatalf("acknowledgement not retained in memory: %v, %+v", err, s.pending())
	}
	must(s.acknowledge(moved))

	movedState := filepath.Join(root, "moved-state")
	must(os.Rename(filepath.Join(movedVar, "lib", "ironline"), movedState))
	must(os.Rename(movedVar, varDir))
	if err := reconcile(nil); !os.IsNotExist(err) {
		t.Fatalf("restored original should still lack the state directory: %v", err)
	}
	restored := s.pending()
	if len(restored) != 1 || restored[0].Path != "system/var" || restored[0].Change != "restored" || !s.dirty {
		t.Fatalf("restoration was not retained in memory: %+v", restored)
	}
	must(os.Rename(movedState, stateDir))
	must(reconcile(nil))
	must(reconcile(nil))
	reloaded := loadCritical(statePath, "fixture")
	if s.dirty || !slices.Equal(reloaded.pending(), restored) || reloaded.disk.Directories["var"].Original != baseline {
		t.Fatalf("retry did not persist the original identity and only unacknowledged events: %+v", reloaded.disk)
	}
}
