package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

type quarantineRecord struct {
	Original  string      `json:"original"`
	Signature string      `json:"signature"`
	Mode      os.FileMode `json:"mode"`
	UID       int         `json:"uid"`
	GID       int         `json:"gid"`
}

func init() {
	openScanFile = openLinuxScan
	quarantineFile = quarantineLinux
	restoreFile = restoreLinux
	fileChanged = func(info os.FileInfo) time.Time {
		stat := info.Sys().(*syscall.Stat_t)
		return time.Unix(stat.Ctim.Unix())
	}
}

func openLinuxScan(dir *os.Root, name string) (*os.File, error) {
	filedir, err := dir.Open(".")
	if err != nil {
		return nil, err
	}
	defer filedir.Close()
	fd, err := syscall.Openat(int(filedir.Fd()), name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), name), nil
}

func openDirectory(path string) (*os.File, error) {
	// Pin each directory without following symlinks, including the original restore destination.
	dir, err := os.Open("/")
	if err != nil {
		return nil, err
	}
	for _, name := range splitAbsolute(path) {
		fd, err := syscall.Openat(int(dir.Fd()), name, syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
		dir.Close()
		if err != nil {
			return nil, err
		}
		dir = os.NewFile(uintptr(fd), name)
	}
	return dir, nil
}

func splitAbsolute(path string) []string {
	var names []string
	for path != "/" && filepath.IsAbs(path) {
		names = append([]string{filepath.Base(path)}, names...)
		path = filepath.Dir(path)
	}
	return names
}

func privateQuarantine(state string, create bool) (*os.File, error) {
	parent, err := openDirectory(filepath.Dir(state))
	if err != nil {
		return nil, err
	}
	defer parent.Close()
	path := filepath.Join(fdPath(parent), filepath.Base(state))
	if create {
		if err := os.Mkdir(path, 0700); err != nil && !errors.Is(err, os.ErrExist) {
			return nil, err
		}
	}
	fd, err := syscall.Openat(int(parent.Fd()), filepath.Base(state), syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	dir := os.NewFile(uintptr(fd), state)
	info, err := dir.Stat()
	if err != nil || info.Mode().Perm() != 0700 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		dir.Close()
		return nil, errors.New("quarantine requires a private directory owned by the agent")
	}
	return dir, nil
}

func fdPath(dir *os.File) string { return fmt.Sprintf("/proc/self/fd/%d", dir.Fd()) }

func quarantineLinux(dir *os.Root, file *os.File, name, original, state, hash, id string) error {
	source, err := openDirectory(filepath.Dir(original))
	if err != nil {
		return err
	}
	defer source.Close()
	dirInfo, err := dir.Stat(".")
	if err != nil {
		return err
	}
	linked, err := source.Stat()
	if err != nil || !os.SameFile(dirInfo, linked) {
		return errors.New("source directory changed during scan")
	}
	before, err := file.Stat()
	if err != nil || before.Sys().(*syscall.Stat_t).Nlink != 1 {
		return errors.New("quarantine requires a single linked file")
	}
	src := filepath.Join(fdPath(source), name)
	current, err := os.Lstat(src)
	if err != nil || !os.SameFile(current, before) {
		return errors.New("source changed during scan")
	}
	if _, err := file.Seek(0, io.SeekStart); err != nil {
		return err
	}
	if !hasFileHash(file, hash) {
		return errors.New("file changed during scan")
	}
	dst, err := privateQuarantine(state, true)
	if err != nil {
		return err
	}
	defer dst.Close()
	entry, sidecar := hash, ""
	var meta *os.File
	for copies := 1; ; copies++ {
		sidecar = filepath.Join(fdPath(dst), entry+".json")
		meta, err = os.OpenFile(sidecar, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if !errors.Is(err, os.ErrExist) || copies > 99 {
			break
		}
		entry = fmt.Sprintf("%s.%d", hash, copies)
	}
	if err != nil {
		return err
	}
	defer meta.Close()
	ok := false
	defer func() {
		if !ok {
			os.Remove(sidecar)
		}
	}()
	stat := before.Sys().(*syscall.Stat_t)
	err = json.NewEncoder(meta).Encode(quarantineRecord{original, id, before.Mode().Perm(), int(stat.Uid), int(stat.Gid)})
	if err != nil {
		return err
	}
	if err = meta.Sync(); err != nil {
		return err
	}
	target := filepath.Join(fdPath(dst), entry+".quar")
	if _, err = os.Lstat(target); !errors.Is(err, os.ErrNotExist) {
		return os.ErrExist
	}
	if err = syscall.Renameat(int(source.Fd()), name, int(dst.Fd()), entry+".quar"); err != nil {
		return err
	}
	ok = true
	after, err := os.Lstat(target)
	if err != nil || !os.SameFile(before, after) || after.Sys().(*syscall.Stat_t).Nlink != 1 {
		if err := os.Link(target, src); err == nil && os.Remove(target) == nil {
			ok = false
		}
		return errors.New("source changed during quarantine")
	}
	return file.Chmod(0)
}

func hasFileHash(file *os.File, hash string) bool {
	digest := sha256.New()
	n, err := io.Copy(digest, io.LimitReader(file, maxScanFile+1))
	return err == nil && n <= maxScanFile && hex.EncodeToString(digest.Sum(nil)) == hash
}

func restoreLinux(state, entry string) error {
	if !quarantineID.MatchString(entry) {
		return errors.New("restore requires a lowercase SHA-256 hash, plus .N for an identical copy")
	}
	hash := entry[:64]
	dir, err := privateQuarantine(state, false)
	if err != nil {
		return err
	}
	defer dir.Close()
	sidecar := filepath.Join(fdPath(dir), entry+".json")
	meta, err := os.Open(sidecar)
	if err != nil {
		return err
	}
	defer meta.Close()
	var record quarantineRecord
	if err := json.NewDecoder(io.LimitReader(meta, 4096)).Decode(&record); err != nil ||
		!filepath.IsAbs(record.Original) || filepath.Clean(record.Original) != record.Original ||
		record.Mode&^os.ModePerm != 0 || record.UID < 0 || record.GID < 0 {
		return errors.New("invalid quarantine metadata")
	}
	dest, err := openDirectory(filepath.Dir(record.Original))
	if err != nil {
		return err
	}
	defer dest.Close()
	fd, err := syscall.Openat(int(dir.Fd()), entry+".quar", syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK|syscall.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), entry+".quar")
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || !hasFileHash(file, hash) {
		return errors.New("quarantined content does not match the requested hash")
	}
	target := filepath.Join(fdPath(dir), entry+".quar")
	original := filepath.Join(fdPath(dest), filepath.Base(record.Original))
	if err := file.Chown(record.UID, record.GID); err != nil {
		return err
	}
	if err := file.Chmod(record.Mode); err != nil {
		return err
	}
	if err := os.Link(target, original); err != nil {
		return errors.Join(err, file.Chmod(0))
	}
	if err := os.Remove(target); err != nil {
		return err
	}
	return os.Remove(sidecar)
}
