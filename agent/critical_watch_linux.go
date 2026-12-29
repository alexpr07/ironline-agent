package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"log"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

type directoryStatus struct {
	id        directoryIdentity
	available bool
	exists    bool
}

func startCriticalWatch(ctx context.Context, enabled, logDestination bool, enrollment string, current func() profile) *criticalState {
	if !enabled || os.Geteuid() != 0 {
		return nil
	}
	state := loadCritical(filepath.Join(agentState, "critical-directories.json"), enrollment)
	if logDestination {
		state.moveRoot = "/"
	}
	go state.watch(ctx, "/", func() bool { return current().mode != "off" }, time.Second)
	return state
}

func (s *criticalState) moveDestination(name string, original directoryIdentity, pin int) string {
	if s.moveRoot == "" {
		return ""
	}
	dest, err := os.Readlink("/proc/self/fd/" + strconv.Itoa(pin))
	if err != nil || len(dest) > 512 || !filepath.IsAbs(dest) || filepath.Clean(dest) != dest ||
		strings.HasSuffix(dest, " (deleted)") || dest == filepath.Join(s.moveRoot, name) {
		return ""
	}
	var info syscall.Stat_t
	if err := syscall.Lstat(dest, &info); err != nil || info.Mode&syscall.S_IFMT != syscall.S_IFDIR ||
		(directoryIdentity{uint64(info.Dev), info.Ino}) != original {
		return ""
	}
	return dest
}

func readDirectory(root int, name string) (directoryStatus, int) {
	fd, err := syscall.Openat(root, name, metadataFD, 0)
	if err != nil {
		return directoryStatus{available: errors.Is(err, syscall.ENOENT)}, -1
	}
	var info syscall.Stat_t
	if err := syscall.Fstat(fd, &info); err != nil {
		syscall.Close(fd)
		return directoryStatus{}, -1
	}
	if info.Mode&syscall.S_IFMT != syscall.S_IFDIR {
		syscall.Close(fd)
		return directoryStatus{available: true, exists: true}, -1
	}
	return directoryStatus{directoryIdentity{uint64(info.Dev), info.Ino}, true, true}, fd
}

func (s *criticalState) reconcile(root int, hints map[string]string, watchLost, watching bool, pins map[string]int) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.disk
	next.Directories = maps.Clone(next.Directories)
	next.Pending = slices.Clone(next.Pending)
	add := func(name, change string) { next.Pending = append(next.Pending, criticalEvent(name, change)) }
	for _, name := range criticalNames {
		row, known := next.Directories[name]
		status, fd := readDirectory(root, name)
		if !known && status.id.Ino == 0 {
			continue
		}
		if !known {
			row.Original = status.id
		}
		if fd >= 0 {
			if _, pinned := pins[name]; !pinned && row.Original == status.id {
				pins[name] = fd
			} else {
				syscall.Close(fd)
			}
		}
		wasLost := row.Lost
		if watchLost || !watching || !status.available {
			if !row.Lost {
				add(name, "watch_lost")
			}
			row.Lost = true
		}
		if status.available {
			change := row.Change
			switch {
			case status.id == row.Original && status.exists:
				if known && change == "" && hints[name] != "" {
					add(name, hints[name])
					change = hints[name]
				}
				if (change != "" || row.Lost) && watching && !watchLost {
					add(name, "restored")
					change = ""
				}
			case status.exists:
				if known && change == "" && hints[name] != "" {
					add(name, hints[name])
				}
				change = "replaced"
			case hints[name] != "":
				change = hints[name]
			case change != "moved" && change != "deleted":
				change = "missing"
			}
			if change != "" && (change != row.Change || wasLost && watching && !watchLost) {
				add(name, change)
			}
			if watching && !watchLost {
				row.Lost = false
			}
			row.Change = change
		}
		next.Directories[name] = row
	}
	if maps.Equal(next.Directories, s.disk.Directories) && len(next.Pending) == len(s.disk.Pending) {
		if s.dirty {
			return s.persistLocked()
		}
		return nil
	}
	if len(next.Pending) > criticalLimit {
		return errors.New("critical directory reports awaiting delivery")
	}
	for _, event := range next.Pending[len(s.disk.Pending):] {
		name := strings.TrimPrefix(event.Path, "system/")
		log.Printf("critical directory /%s: %s", name, event.Change)
		if pin, ok := pins[name]; ok && event.Change == "moved" {
			if dest := s.moveDestination(name, next.Directories[name].Original, pin); dest != "" {
				log.Printf("critical directory /%s now visible at %q", name, dest)
			}
		}
	}
	s.disk = next
	return s.persistLocked()
}

func drainDirectoryWatch(fd int) (map[string]string, bool) {
	hints := make(map[string]string)
	var buf [8192]byte
	for i := 0; i < 16; i++ {
		n, err := syscall.Read(fd, buf[:])
		if err == syscall.EAGAIN {
			return hints, true
		}
		if err != nil || n <= 0 {
			return nil, false
		}
		for data := buf[:n]; len(data) != 0; {
			const header = syscall.SizeofInotifyEvent
			if len(data) < header {
				return nil, false
			}
			mask := binary.NativeEndian.Uint32(data[4:])
			length := int(binary.NativeEndian.Uint32(data[12:]))
			if length < 0 || length > len(data)-header ||
				mask&(syscall.IN_Q_OVERFLOW|syscall.IN_IGNORED|syscall.IN_UNMOUNT|syscall.IN_MOVE_SELF|syscall.IN_DELETE_SELF) != 0 {
				return nil, false
			}
			name, _, _ := bytes.Cut(data[header:header+length], []byte{0})
			data = data[header+length:]
			if mask&syscall.IN_ISDIR == 0 || !slices.Contains(criticalNames[:], string(name)) {
				continue
			}
			switch {
			case mask&syscall.IN_MOVED_FROM != 0:
				hints[string(name)] = "moved"
			case mask&syscall.IN_DELETE != 0:
				hints[string(name)] = "deleted"
			}
		}
	}
	return nil, false
}

func (s *criticalState) watch(ctx context.Context, root string, active func() bool, interval time.Duration) {
	fd := -1
	closeWatch := func() {
		if fd >= 0 {
			syscall.Close(fd)
			fd = -1
		}
	}
	defer closeWatch()
	pins := make(map[string]int)
	defer func() {
		for _, pin := range pins {
			syscall.Close(pin)
		}
	}()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	failed := false
	for ctx.Err() == nil {
		if !active() {
			closeWatch()
		} else {
			var hints map[string]string
			gapped := false
			if fd >= 0 {
				var ok bool
				hints, ok = drainDirectoryWatch(fd)
				if !ok {
					closeWatch()
					gapped = true
				}
			} else if watch, err := syscall.InotifyInit1(syscall.IN_NONBLOCK | syscall.IN_CLOEXEC); err == nil {
				fd = watch
				if _, err := syscall.InotifyAddWatch(fd, root, syscall.IN_ONLYDIR|syscall.IN_DONT_FOLLOW|syscall.IN_MOVED_FROM|
					syscall.IN_MOVED_TO|syscall.IN_DELETE|syscall.IN_CREATE|syscall.IN_MOVE_SELF|syscall.IN_DELETE_SELF); err != nil {
					closeWatch()
				}
			}
			rootFD, err := syscall.Open(root, directoryFD, 0)
			if err != nil {
				closeWatch()
			}
			err = s.reconcile(rootFD, hints, gapped, fd >= 0, pins)
			if rootFD >= 0 {
				syscall.Close(rootFD)
			}
			if err != nil && !failed {
				log.Print("could not persist critical directory reports")
			}
			failed = err != nil
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}
