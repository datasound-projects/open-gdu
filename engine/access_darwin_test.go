package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestScanAccessProbes(t *testing.T) {
	home, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	check := func(want string) {
		t.Helper()
		if got := scanAccessAt(home); got != want {
			t.Fatalf("scan access = %s, want %s", got, want)
		}
	}
	check("unknown")
	for _, dir := range []string{"Library/Safari", "Library/Messages"} {
		if err := os.MkdirAll(filepath.Join(home, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	safari := filepath.Join(home, "Library/Safari/History.db")
	if err := os.WriteFile(safari, []byte("synthetic"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(safari, filepath.Join(home, "Library/Messages/chat.db")); err != nil {
		t.Fatal(err)
	}
	check("unknown")
	if err := os.Mkdir(filepath.Join(home, "Library/Mail"), 0700); err != nil {
		t.Fatal(err)
	}
	check("verified")
	if os.Geteuid() != 0 {
		if err := os.Chmod(safari, 0); err != nil {
			t.Fatal(err)
		}
		check("restricted")
	}
}
