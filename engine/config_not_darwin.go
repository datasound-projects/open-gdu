//go:build !darwin

package main

import "os"

func locallyAvailable(os.FileInfo) bool { return true }
