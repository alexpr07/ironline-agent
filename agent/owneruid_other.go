//go:build !linux

package main

import "os"

func ownerUID(info os.FileInfo) (uint32, bool) {
	return 0, false
}
