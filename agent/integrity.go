package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

const integrityEntries = 4096
const integrityFileLimit = 8 << 20
const integrityTotalLimit = 128 << 20
const integrityPending = 2 * integrityEntries

var integrityComponent = regexp.MustCompile(`^[A-Za-z0-9_.-]{1,80}$`)
var openIntegrityFile = func(root *os.Root, name string) (*os.File, error) { return root.Open(name) }

var systemIntegrityRoots = []string{"/etc/passwd", "/etc/group", "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d",
	"/etc/crontab", "/etc/cron.d", "/etc/systemd/system"}
var systemIntegrityLabels = [...]string{"accounts", "groups", "sshd", "sshd-dropins", "crontab", "cron-jobs", "systemd"}

type integrityEvent struct {
	ID     string `json:"id"`
	Path   string `json:"path"`
	Change string `json:"change"`
}

type integrityDisk struct {
	Binding string
	Files   map[string]string
	Pending []integrityEvent
}

type integrityState struct {
	mu              sync.Mutex
	path            string
	binding         string
	roots           []string
	disk            integrityDisk
	optionalParents bool
}

func integrityRoots(raw string) ([]string, error) {
	var roots []string
	if raw == "" {
		return roots, nil
	}
	for part := range strings.SplitSeq(raw, ":") {
		path := filepath.Clean(part)
		if !filepath.IsAbs(path) || path == filepath.Dir(path) || len(roots) >= 8 {
			return nil, errors.New("IRONLINE_INTEGRITY_PATHS requires at most eight absolute files or directories, excluding filesystem roots")
		}
		if !slices.Contains(roots, path) {
			roots = append(roots, path)
		}
	}
	return roots, nil
}

func loadIntegrity(path, enrollment string, roots []string) *integrityState {
	binding := fmt.Sprintf("%x", sha256.Sum256([]byte(enrollment+"\x00"+strings.Join(roots, "\x00"))))
	s := &integrityState{path: path, binding: binding, roots: roots}
	f, err := os.Open(path)
	if err != nil {
		return s
	}
	defer f.Close()
	var disk integrityDisk
	if json.NewDecoder(io.LimitReader(f, 8<<20)).Decode(&disk) == nil && disk.Binding == binding &&
		len(disk.Pending) <= integrityPending && len(disk.Files) <= integrityEntries {
		s.disk = disk
	}
	return s
}

func integrityLabel(index int, rel string) string {
	label := fmt.Sprintf("root-%d", index+1)
	parts := strings.Split(filepath.ToSlash(rel), "/")
	for i, part := range parts {
		if !integrityComponent.MatchString(part) || part == "." || part == ".." {
			sum := sha256.Sum256([]byte(part))
			parts[i] = "~" + hex.EncodeToString(sum[:12])
		}
	}
	name := strings.Join(parts, "/")
	if len(label)+1+len(name) > 240 {
		sum := sha256.Sum256([]byte(rel))
		name = "~" + hex.EncodeToString(sum[:12])
	}
	return label + "/" + name
}

func integritySnapshot(ctx context.Context, roots []string, optionalParents bool) (map[string]string, error) {
	files := make(map[string]string)
	entries, bytes := 0, int64(0)
	for i, path := range roots {
		if err := snapshotRoot(ctx, i, path, optionalParents, files, &entries, &bytes); err != nil {
			return nil, err
		}
	}
	return files, ctx.Err()
}

func snapshotRoot(ctx context.Context, index int, path string, optionalParents bool, files map[string]string, entries *int, bytes *int64) error {
	parent := filepath.Dir(path)
	resolved, err := filepath.EvalSymlinks(parent)
	if optionalParents && errors.Is(err, os.ErrNotExist) {
		grand := filepath.Dir(parent)
		if resolved, err := filepath.EvalSymlinks(grand); err == nil && resolved == grand {
			if _, err := os.Lstat(parent); errors.Is(err, os.ErrNotExist) {
				return nil
			}
		}
	}
	if err != nil || resolved != parent {
		return errors.New("integrity parent missing or traverses a symlink")
	}
	root, err := os.OpenRoot(parent)
	if err != nil {
		return err
	}
	defer root.Close()
	base := filepath.Base(path)
	info, err := root.Lstat(base)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var walk func(*os.Root, string, string, fs.FileInfo, int) error
	walk = func(root *os.Root, name, rel string, info fs.FileInfo, depth int) error {
		(*entries)++
		if *entries > integrityEntries || depth > 32 {
			return errors.New("integrity scan entry or depth limit reached")
		}
		if err := ctx.Err(); err != nil {
			return err
		}
		if info.IsDir() {
			dir, err := root.OpenRoot(name)
			if err != nil {
				return err
			}
			defer dir.Close()
			opened, err := dir.Stat(".")
			if err != nil || !os.SameFile(info, opened) {
				return errors.New("integrity directory changed before scan")
			}
			f, err := dir.Open(".")
			if err != nil {
				return err
			}
			children, err := f.ReadDir(integrityEntries - *entries + 1)
			f.Close()
			if err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			for _, child := range children {
				stat, err := dir.Lstat(child.Name())
				if err != nil {
					return err
				}
				if err := walk(dir, child.Name(), filepath.Join(rel, child.Name()), stat, depth+1); err != nil {
					return err
				}
			}
			after, err := root.Lstat(name)
			if err != nil || !os.SameFile(info, after) || !info.ModTime().Equal(after.ModTime()) {
				return errors.New("integrity directory changed during scan")
			}
		} else if info.Mode().IsRegular() {
			if info.Size() > integrityFileLimit || *bytes+info.Size() > integrityTotalLimit {
				return errors.New("integrity scan byte limit reached")
			}
			sum, err := integrityHash(root, name, info)
			if err != nil {
				return err
			}
			if rel == "" {
				rel = "file"
			}
			files[integrityLabel(index, rel)] = sum
			*bytes += info.Size()
		}
		return nil
	}
	return walk(root, base, "", info, 0)
}

func integrityHash(root *os.Root, name string, before fs.FileInfo) (string, error) {
	f, err := openIntegrityFile(root, name)
	if err != nil {
		return "", err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !opened.Mode().IsRegular() || !os.SameFile(before, opened) {
		return "", errors.New("integrity file changed before it could be read")
	}
	hash := sha256.New()
	n, err := io.Copy(hash, io.LimitReader(f, before.Size()+1))
	after, statErr := root.Lstat(name)
	if err != nil || statErr != nil || !os.SameFile(before, after) || n != before.Size() || after.Size() != before.Size() ||
		!after.ModTime().Equal(before.ModTime()) {
		return "", errors.New("integrity file changed during scan")
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func (s *integrityState) scan(ctx context.Context) error {
	if len(s.roots) == 0 {
		return nil
	}
	files, err := integritySnapshot(ctx, s.roots, s.optionalParents)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := integrityDisk{s.binding, files, slices.Clone(s.disk.Pending)}
	add := func(path, change string) {
		next.Pending = append(next.Pending, integrityEvent{hex.EncodeToString(randBytes()), path, change})
	}
	if s.disk.Files != nil {
		for path, sum := range files {
			if old, ok := s.disk.Files[path]; !ok {
				add(path, "created")
			} else if old != sum {
				add(path, "modified")
			}
		}
		for path := range s.disk.Files {
			if _, ok := files[path]; !ok {
				add(path, "deleted")
			}
		}
	}
	if len(next.Pending) > integrityPending {
		return errors.New("integrity changes awaiting report; holding last complete snapshot")
	}
	if err := writePrivate(s.path, next); err != nil {
		return err
	}
	s.disk = next
	return nil
}

func randBytes() []byte {
	var id [16]byte
	rand.Read(id[:])
	return id[:]
}

func (s *integrityState) pending() []integrityEvent {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.disk.Pending[:min(8, len(s.disk.Pending))])
}

func batchIntegrity(critical []integrityEvent, system, custom *integrityState) ([]integrityEvent, int, int) {
	batch := slices.Clone(critical[:min(len(critical), 8)])
	systemCount := 0
	for _, event := range system.pending() {
		if len(batch) == 8 || systemCount == 4 {
			break
		}
		root, _, ok := strings.Cut(event.Path, "/")
		if !ok || len(root) != 6 || !strings.HasPrefix(root, "root-") || root[5] < '1' || root[5] > '7' {
			break
		}
		event.Path = "system-config/" + systemIntegrityLabels[root[5]-'1']
		batch = append(batch, event)
		systemCount++
	}
	files := custom.pending()
	return append(batch, files[:min(len(files), 8-len(batch))]...), min(len(critical), 8), systemCount
}

func (s *integrityState) watch(ctx context.Context, current func() profile) {
	timer := time.NewTicker(time.Minute)
	defer timer.Stop()
	for ctx.Err() == nil {
		if current().mode != "off" {
			job, cancel := context.WithTimeout(ctx, 20*time.Second)
			err := s.scan(job)
			cancel()
			if err != nil && ctx.Err() == nil {
				log.Print("integrity scan incomplete; retaining previous snapshot")
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
	}
}

func (s *integrityState) acknowledge(batch []integrityEvent) error {
	if len(batch) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.disk
	next.Pending = slices.DeleteFunc(slices.Clone(next.Pending), func(event integrityEvent) bool {
		return slices.ContainsFunc(batch, func(value integrityEvent) bool { return value.ID == event.ID })
	})
	if err := writePrivate(s.path, next); err != nil {
		return err
	}
	s.disk = next
	return nil
}
