// gdu-classify adapts GDU's in-process analyzer and cleanup classifier.
package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/dundee/gdu/v5/pkg/cleanup"
	"github.com/dundee/gdu/v5/pkg/device"
	"gopkg.in/yaml.v3"
)

const version = "v5.39.0"
const protocol = "gdu-classify " + version + " scan/7"

type match struct {
	Path       string             `json:"path"`
	Category   cleanup.Category   `json:"category"`
	Confidence cleanup.Confidence `json:"confidence"`
	Hint       string             `json:"hint"`
}

type policy struct {
	NoDelete     bool           `yaml:"no-delete"`
	Since        string         `yaml:"since"`
	Until        string         `yaml:"until"`
	MinAge       string         `yaml:"min-age"`
	MaxAge       string         `yaml:"max-age"`
	Types        []string       `yaml:"type"`
	ExcludeTypes []string       `yaml:"exclude-type"`
	IgnoreDirs   []string       `yaml:"ignore-dirs"`
	IgnoreRules  []string       `yaml:"ignore-dir-patterns"`
	IgnoreFile   string         `yaml:"ignore-from-file"`
	Gitignore    string         `yaml:"ignore-from-gitignore"`
	Cleanup      cleanup.Config `yaml:"cleanup"`
}

type reviewPolicy struct {
	Blocked  bool   `json:"blocked"`
	Revision string `json:"revision"`
}

func (p policy) review() (reviewPolicy, error) {
	config, err := json.Marshal(p)
	if err != nil {
		return reviewPolicy{}, err
	}
	return reviewPolicy{
		Blocked: p.NoDelete || p.Since != "" || p.Until != "" || p.MinAge != "" || p.MaxAge != "" ||
			len(p.Types) != 0 || len(p.ExcludeTypes) != 0 || p.IgnoreFile != "" || p.Gitignore != "",
		Revision: fmt.Sprintf("%x", sha256.Sum256(config)),
	}, nil
}

func readPolicy() (policy, error) {
	var p policy
	files := []string{}
	if runtime.GOOS != "windows" {
		files = append(files, "/etc/gdu.yaml")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return p, err
	}
	path := filepath.Join(home, ".config", "gdu", "gdu.yaml")
	if _, err := os.Lstat(path); os.IsNotExist(err) {
		path = filepath.Join(home, ".gdu.yaml")
	}
	files = append(files, path)
	for _, file := range files {
		data, err := readPolicyFile(file)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return p, err
		}
		if err := yaml.Unmarshal(data, &p); err != nil {
			return p, err
		}
	}
	return p, nil
}

const maxPolicyBytes = 1 << 20

func readPolicyFile(path string) ([]byte, error) {
	entry, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !entry.Mode().IsRegular() || entry.Size() > maxPolicyBytes || !locallyAvailable(entry) {
		return nil, fmt.Errorf("GDU configuration must be a regular local file of at most 1 MiB")
	}
	file, err := openConfig(path)
	if err != nil {
		return nil, fmt.Errorf("could not open GDU configuration: %v", err)
	}
	defer file.Close()
	opened, err := file.Stat()
	if err != nil {
		return nil, err
	}
	if !opened.Mode().IsRegular() || !os.SameFile(entry, opened) || !locallyAvailable(opened) {
		return nil, fmt.Errorf("GDU configuration changed while opening it")
	}
	data, err := io.ReadAll(io.LimitReader(file, maxPolicyBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxPolicyBytes {
		return nil, fmt.Errorf("GDU configuration exceeds 1 MiB")
	}
	current, err := os.Lstat(path)
	if err != nil || !os.SameFile(opened, current) || current.Size() != opened.Size() || !current.ModTime().Equal(opened.ModTime()) {
		return nil, fmt.Errorf("GDU configuration changed while reading it")
	}
	return data, nil
}

type reply[T any] struct {
	Protocol string `json:"protocol"`
	Value    T      `json:"value"`
}

func emit[T any](out io.Writer, value T) error {
	return json.NewEncoder(out).Encode(reply[T]{protocol, value})
}

type volume struct {
	Mount string `json:"mount"`
	Total int64  `json:"total"`
	Used  int64  `json:"used"`
	Free  int64  `json:"free"`
}

func listVolumes() error {
	devices, err := device.Getter.GetDevicesInfo()
	if err != nil {
		return err
	}
	volumes := make([]volume, 0, len(devices))
	for _, d := range devices {
		if d.Size >= 0 && d.Free >= 0 && d.Free <= d.Size {
			volumes = append(volumes, volume{d.MountPoint, d.Size, d.GetUsage(), d.Free})
		}
	}
	return emit(os.Stdout, volumes)
}

func run(args []string) error {
	if len(args) == 2 && args[1] == "--parent" {
		switch args[0] {
		case "--drives", "--policy", "--check-access":
			go watchParent()
			args = args[:1]
		}
	}
	if len(args) == 1 {
		switch args[0] {
		case "--version":
			fmt.Println(protocol)
			return nil
		case "--drives":
			return listVolumes()
		case "--check-access":
			return emit(os.Stdout, scanAccess())
		case "--scan":
			req, err := readScanRequest(os.Stdin)
			if err != nil {
				return err
			}
			go watchParent()
			p, err := readPolicy()
			if err != nil {
				return err
			}
			return runScan(p, req, os.Stdout)
		case "--policy":
			p, err := readPolicy()
			if err != nil {
				return err
			}
			review, err := p.review()
			if err != nil {
				return err
			}
			return emit(os.Stdout, review)
		}
	}
	return fmt.Errorf("expected --scan, --drives, --check-access, --policy or --version")
}

func watchParent() {
	// The Rust parent keeps the write end open for the entire scan. Exit
	// even when a filesystem call is blocked or no progress is emitted.
	var signal [1]byte
	_, _ = os.Stdin.Read(signal[:])
	os.Exit(2)
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
