package main

import (
	_ "embed"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/sys/unix"
)

//go:embed access-probes.txt
var accessProbes string

// These locations require preapproval. Never read or export their contents.
func scanAccess() string {
	home, err := os.UserHomeDir()
	if err != nil || !filepath.IsAbs(home) {
		return "unknown"
	}
	return scanAccessAt(home)
}

func scanAccessAt(home string) string {
	readable := 0
	for _, probe := range strings.FieldsFunc(accessProbes, func(r rune) bool { return r == '\n' }) {
		kind, path, ok := strings.Cut(probe, " ")
		if !ok {
			continue
		}
		switch probeAccess(filepath.Join(home, path), kind == "dir") {
		case "restricted":
			return "restricted"
		case "verified":
			readable++
		}
	}
	if readable >= 2 {
		return "verified"
	}
	return "unknown"
}

func probeAccess(path string, dir bool) string {
	const safeOpen = unix.O_NOFOLLOW_ANY | unix.O_NONBLOCK | unix.O_CLOEXEC
	fd, err := unix.Open(path, unix.O_EVTONLY|safeOpen, 0)
	if err != nil {
		return accessError(err)
	}
	defer unix.Close(fd)
	var before unix.Stat_t
	if unix.Fstat(fd, &before) != nil || before.Flags&unix.SF_DATALESS != 0 {
		return "unknown"
	}
	flags, kind := safeOpen, uint16(unix.S_IFREG)
	if dir {
		flags |= unix.O_DIRECTORY
		kind = unix.S_IFDIR
	}
	if before.Mode&unix.S_IFMT != kind {
		return "unknown"
	}
	check, err := unix.Open(path, unix.O_RDONLY|flags, 0)
	if err != nil {
		return accessError(err)
	}
	defer unix.Close(check)
	var after unix.Stat_t
	if unix.Fstat(check, &after) == nil && before.Dev == after.Dev && before.Ino == after.Ino {
		return "verified"
	}
	return "unknown"
}

func accessError(err error) string {
	if err == unix.EACCES || err == unix.EPERM {
		return "restricted"
	}
	return "unknown"
}
