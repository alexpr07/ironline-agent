package main

import (
	"strings"
	"syscall"
)

const linuxOPath = 0x200000
const metadataFD = linuxOPath | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
const directoryFD = metadataFD | syscall.O_DIRECTORY

func inspectConfigFile(root, relative string) string {
	if configFiles["/"+relative] != relative || relative == "" {
		return "unknown"
	}
	fd, err := syscall.Open("/", directoryFD, 0)
	if err != nil {
		return "unknown"
	}
	defer func() { syscall.Close(fd) }()
	walk := func(name string, flags int) error {
		child, err := syscall.Openat(fd, name, flags, 0)
		if err == nil {
			syscall.Close(fd)
			fd = child
		}
		return err
	}
	for part := range strings.SplitSeq(strings.TrimPrefix(root, "/"), "/") {
		if part == "" || part == "." || part == ".." || walk(part, directoryFD) != nil {
			return "unknown"
		}
	}
	parent, name, nested := strings.Cut(relative, "/")
	if nested {
		if err = walk(parent, directoryFD); err != nil {
			if err == syscall.ENOENT {
				return "absent"
			}
			return "unknown"
		}
	} else {
		name = parent
	}
	if err = walk(name, metadataFD); err != nil {
		if err == syscall.ENOENT {
			return "absent"
		}
		return "unknown"
	}
	var info syscall.Stat_t
	if syscall.Fstat(fd, &info) != nil || info.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return "unknown"
	}
	return "present"
}
