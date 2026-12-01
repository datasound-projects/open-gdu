package main

import (
	"os"
	"syscall"
)

func locallyAvailable(info os.FileInfo) bool {
	const sfDataless = 0x40000000
	stat, ok := info.Sys().(*syscall.Stat_t)
	return ok && stat.Flags&sfDataless == 0
}
