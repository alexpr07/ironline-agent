package main

import (
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"slices"
	"sync"
)

var criticalNames = [...]string{"etc", "usr", "var", "home", "boot", "opt", "srv"}

const criticalLimit = 256

type directoryIdentity struct{ Dev, Ino uint64 }

type criticalDirectory struct {
	Original directoryIdentity
	Change   string
	Lost     bool
}

type criticalDisk struct {
	Enrollment  string
	Directories map[string]criticalDirectory
	Pending     []integrityEvent
}

type criticalState struct {
	mu       sync.Mutex
	path     string
	disk     criticalDisk
	dirty    bool
	moveRoot string
}

func loadCritical(path, enrollment string) *criticalState {
	s := &criticalState{path: path, disk: criticalDisk{Enrollment: enrollment, Directories: make(map[string]criticalDirectory)}}
	if f, err := os.Open(path); err == nil {
		defer f.Close()
		var disk criticalDisk
		if json.NewDecoder(io.LimitReader(f, 64<<10)).Decode(&disk) == nil &&
			disk.Enrollment == enrollment && disk.Directories != nil &&
			len(disk.Directories) <= len(criticalNames) && len(disk.Pending) <= criticalLimit {
			s.disk = disk
		}
	}
	return s
}

func (s *criticalState) pending() []integrityEvent {
	if s == nil {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.disk.Pending[:min(8, len(s.disk.Pending))])
}

func (s *criticalState) acknowledge(batch []integrityEvent) error {
	if len(batch) == 0 {
		return nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	next := s.disk
	next.Pending = slices.DeleteFunc(slices.Clone(next.Pending), func(event integrityEvent) bool {
		return slices.ContainsFunc(batch, func(accepted integrityEvent) bool { return accepted.ID == event.ID })
	})
	if len(next.Pending) == len(s.disk.Pending) {
		return nil
	}
	s.disk = next
	return s.persistLocked()
}

func (s *criticalState) persistLocked() error {
	err := writePrivate(s.path, s.disk)
	s.dirty = err != nil
	return err
}

func criticalEvent(name, change string) integrityEvent {
	return integrityEvent{hex.EncodeToString(randBytes()), "system/" + name, change}
}
