//go:build linux

package main

import (
	"os"
	"syscall"
)

func ownerUID(info os.FileInfo) (uint32, bool) {
	if stat, ok := info.Sys().(*syscall.Stat_t); ok {
		return stat.Uid, true
	}
	return 0, false
}
