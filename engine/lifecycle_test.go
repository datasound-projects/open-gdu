package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"testing"
	"time"
)

func TestParentLifecycle(t *testing.T) {
	if os.Getenv("OPEN_GDU_TEST_WATCH_PARENT") == "1" {
		fmt.Println("ready")
		watchParent()
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	helper := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestParentLifecycle$")
	helper.Env = append(os.Environ(), "OPEN_GDU_TEST_WATCH_PARENT=1")
	stdin, err := helper.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	stdout, err := helper.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := helper.Start(); err != nil {
		t.Fatal(err)
	}
	line, readErr := bufio.NewReader(stdout).ReadString('\n')
	closeErr := stdin.Close()
	waitErr := helper.Wait()
	if line != "ready\n" || readErr != nil || closeErr != nil {
		t.Fatalf("watcher did not start: %q, %v, %v", line, readErr, closeErr)
	}
	var exit *exec.ExitError
	if !errors.As(waitErr, &exit) || exit.ExitCode() != 2 {
		t.Fatalf("watcher did not exit after parent pipe closed: %v", waitErr)
	}
}
