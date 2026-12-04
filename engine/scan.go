package main

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/dundee/gdu/v5/pkg/analyze"
	"github.com/dundee/gdu/v5/pkg/cleanup"
	"github.com/dundee/gdu/v5/pkg/device"
	"github.com/dundee/gdu/v5/pkg/fs"
	"github.com/dundee/gdu/v5/report"
)

type scanRequest struct {
	Protocol              string
	Root, Export, Matches string
	Exclude, Protect      []string
	Sequential, Exclusive bool
}

type scanEvent struct {
	Stage           string        `json:"stage"`
	Items           int64         `json:"items,omitempty"`
	ScanSeconds     float64       `json:"scan_seconds,omitempty"`
	ClassifySeconds float64       `json:"classify_seconds,omitempty"`
	SkipMounts      []string      `json:"skip_mounts,omitempty"`
	Notices         []string      `json:"notices,omitempty"`
	Policy          *reviewPolicy `json:"policy,omitempty"`
}

func readScanRequest(request io.Reader) (scanRequest, error) {
	var req scanRequest
	line, err := bufio.NewReader(io.LimitReader(request, 4<<20)).ReadBytes('\n')
	if err != nil {
		return req, fmt.Errorf("incomplete or oversized scan request: %w", err)
	}
	decoder := json.NewDecoder(bytes.NewReader(line))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&req); err != nil {
		return req, err
	}
	if len(bytes.TrimSpace(line[decoder.InputOffset():])) != 0 {
		return req, fmt.Errorf("unexpected data after scan request")
	}
	if req.Protocol != protocol {
		return req, fmt.Errorf("incompatible Open-GDU scan protocol")
	}
	if !filepath.IsAbs(req.Root) || !filepath.IsAbs(req.Export) || !filepath.IsAbs(req.Matches) {
		return req, fmt.Errorf("scan requires absolute paths")
	}
	return req, nil
}

func runScan(policy policy, req scanRequest, progress io.Writer) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	cfg := policy.Cleanup
	review, err := policy.review()
	if err != nil {
		return err
	}
	cfg.Exclude = append(cfg.Exclude, req.Exclude...)
	cfg.Exclude = append(cfg.Exclude, req.Protect...)
	if len(cfg.Rules) != 0 {
		// Validate user configuration before starting a potentially long scan.
		if _, err := cleanup.NewClassifier(cfg, home); err != nil {
			return err
		}
	}
	ignore := []string{"/proc", "/dev", "/sys", "/run"}
	var notices []string
	for _, path := range policy.IgnoreDirs {
		ignore = append(ignore, path)
		notices = append(notices, "Excluded by GDU configuration · "+path)
	}
	ignore = append(ignore, req.Exclude...)
	var nested []string
	if runtime.GOOS != "windows" {
		mounts, err := device.Getter.GetMounts()
		if err != nil {
			return fmt.Errorf("discovering mount boundaries: %w", err)
		}
		nested = device.GetNestedMountpointsPaths(req.Root, mounts)
		ignore = append(ignore, nested...)
	}
	ui := report.CreateExportUI(io.Discard, io.Discard, false, false, false, 0, 0, false, nil)
	if req.Sequential {
		ui.SetAnalyzer(analyze.CreateSeqAnalyzer())
	}
	ui.SetIgnoreDirPaths(ignore)
	if len(policy.IgnoreRules) != 0 {
		if err := ui.SetIgnoreDirPatterns(policy.IgnoreRules); err != nil {
			return fmt.Errorf("invalid GDU directory exclusion: %w", err)
		}
		for _, rule := range policy.IgnoreRules {
			notices = append(notices, "Excluded by GDU pattern · "+rule)
		}
	}
	if policy.IgnoreFile != "" || policy.Gitignore != "" {
		notices = append(notices, "GDU ignore-file settings are inactive in Open-GDU. Removal review is disabled for this scan.")
	}
	ui.SetIgnoreOtherFilesystems(runtime.GOOS != "windows")
	ui.Analyzer.SetExclusiveSize(req.Exclusive && runtime.GOOS == "linux")
	send := func(event scanEvent) error { return emit(progress, event) }
	if err := send(scanEvent{Stage: "Scanning", SkipMounts: nested, Notices: notices}); err != nil {
		return err
	}
	start := time.Now()
	done := make(chan fs.Item, 1)
	go func() { done <- ui.Analyzer.AnalyzeDir(req.Root, ui.CreateIgnoreFunc(), nil) }()
	ticker := time.NewTicker(240 * time.Millisecond)
	defer ticker.Stop()
	var root fs.Item
	for root == nil {
		select {
		case root = <-done:
		case <-ticker.C:
			if err := send(scanEvent{Stage: "Scanning", Items: ui.Analyzer.GetProgress().ItemCount}); err != nil {
				return err
			}
		}
	}
	root.UpdateStats(make(fs.HardLinkedItems))
	scanSeconds := time.Since(start).Seconds()
	if err := send(scanEvent{Stage: "Classifying", Items: root.GetItemCount()}); err != nil {
		return err
	}
	start = time.Now()
	result, err := classifyMetadata(cfg, home, root)
	if err != nil {
		return err
	}
	if err := writeCompressed(req.Matches, func(writer *bufio.Writer) error {
		return writeMatches(root, result, json.NewEncoder(writer))
	}); err != nil {
		return fmt.Errorf("saving GDU classifications: %w", err)
	}
	classifySeconds := time.Since(start).Seconds()
	if err := send(scanEvent{Stage: "Exporting", Items: root.GetItemCount()}); err != nil {
		return err
	}
	if err := writeCompressed(req.Export, func(writer *bufio.Writer) error {
		if _, err := fmt.Fprintf(writer, "[1,2,{\"progname\":\"gdu\",\"progver\":%q,\"timestamp\":%d},\n", version, time.Now().Unix()); err != nil {
			return err
		}
		attributes := fs.JSONAttributes{"name": {}, "asize": {}, "dsize": {}, "shsize": {}, "items": {}, "mtime": {}, "notreg": {}, "ino": {}}
		if err := root.EncodeJSON(writer, true, attributes); err != nil {
			return err
		}
		_, err := writer.WriteString("]\n")
		return err
	}); err != nil {
		return fmt.Errorf("saving GDU measurements: %w", err)
	}
	return send(scanEvent{Stage: "Complete", Items: root.GetItemCount(), ScanSeconds: scanSeconds,
		ClassifySeconds: classifySeconds, Policy: &review})
}

// The pinned classifier opens .gitignore paths when their names appear in
// the tree. Hide those names only while classifying. The private, completed
// GDU tree is restored before exporting measurements or match paths.
func classifyMetadata(cfg cleanup.Config, home string, root fs.Item) (*cleanup.Result, error) {
	dir, ok := root.(*analyze.Dir)
	if !ok {
		return nil, fmt.Errorf("unexpected GDU root type %T", root)
	}
	var masked []*analyze.File
	defer func() {
		for _, file := range masked {
			file.Name = ".gitignore"
		}
	}()
	names := newCleanupNames()
	markCleanupName(names.directories, dir.GetName())
	stack := []*analyze.Dir{dir}
	for len(stack) > 0 {
		last := len(stack) - 1
		dir = stack[last]
		stack = stack[:last]
		// Traverse the in-memory tree without another sort or filesystem walk.
		for _, child := range dir.Files {
			var file *analyze.File
			switch item := child.(type) {
			case *analyze.Dir:
				markCleanupName(names.directories, item.GetName())
				stack = append(stack, item)
				file = item.File
			case *analyze.File:
				file = item
				markCleanupName(names.extensions, filepath.Ext(file.Name))
			default:
				return nil, fmt.Errorf("unexpected GDU item type %T", child)
			}
			if file.Name == ".gitignore" {
				// NUL cannot occur in a real path component.
				file.Name = "\x00.gitignore"
				masked = append(masked, file)
			}
		}
	}
	classifier, err := scanClassifier(cfg, home, root.GetPath(), &names)
	if err != nil {
		return nil, err
	}
	return classifier.Analyze(root), nil
}

// Eliminate default basename rules that have no possible match in the GDU
// tree. The tables contain only keys used by supported patterns. Upstream
// still evaluates the original rule, including its scope and project markers.
type cleanupNames struct {
	directories map[string]bool
	extensions  map[string]bool
}

func newCleanupNames() cleanupNames {
	names := cleanupNames{directories: make(map[string]bool), extensions: make(map[string]bool)}
	for _, rule := range cleanup.DefaultRules {
		if table, key := names.selector(rule); table != nil {
			table[key] = false
		}
	}
	return names
}

func (names cleanupNames) selector(rule cleanup.Rule) (map[string]bool, string) {
	const glob = "*?[]\\/"
	switch {
	case rule.Dir != "" && !strings.ContainsAny(rule.Dir, glob):
		return names.directories, rule.Dir
	case strings.HasPrefix(rule.File, "*.") && !strings.ContainsAny(rule.File[1:], glob):
		return names.extensions, filepath.Ext(rule.File)
	default:
		return nil, ""
	}
}

func markCleanupName(table map[string]bool, name string) {
	if found, needed := table[name]; needed && !found {
		table[name] = true
	}
}

func (names *cleanupNames) couldMatch(rule cleanup.Rule) bool {
	if names == nil {
		return true
	}
	table, key := names.selector(rule)
	return table == nil || table[key]
}

func scanClassifier(cfg cleanup.Config, home, root string, names *cleanupNames) (*cleanup.Classifier, error) {
	// Each helper process handles one scan. Keep the upstream rules in their
	// original order, pruning only literal absolute path anchors that cannot
	// overlap this root and basename rules absent from the completed tree.
	// User rules retain their original precedence.
	defaults := cleanup.DefaultRules
	active := make([]cleanup.Rule, 0, len(defaults))
	for _, rule := range defaults {
		if ruleCanMatch(rule.Path, home, root) && names.couldMatch(rule) {
			active = append(active, rule)
		}
	}
	cleanup.DefaultRules = active
	defer func() { cleanup.DefaultRules = defaults }()
	return cleanup.NewClassifier(cfg, home)
}

func ruleCanMatch(pattern, home, root string) bool {
	if pattern == "" || runtime.GOOS == "windows" || strings.Contains(pattern, `\`) {
		return true
	}
	if strings.HasPrefix(pattern, "~/") {
		pattern = filepath.Join(home, pattern[2:])
	}
	if !filepath.IsAbs(pattern) {
		return true
	}
	anchor := filepath.Clean(pattern)
	if wildcard := strings.IndexAny(anchor, "*?["); wildcard >= 0 {
		anchor = filepath.Dir(anchor[:wildcard] + "x")
	}
	return within(root, anchor) || within(anchor, root)
}

func within(path, root string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func writeCompressed(path string, write func(*bufio.Writer) error) error {
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return err
	}
	defer file.Close()
	compressed, err := gzip.NewWriterLevel(file, gzip.BestSpeed)
	if err != nil {
		return err
	}
	writer := bufio.NewWriterSize(compressed, 128<<10)
	if err := write(writer); err != nil {
		return err
	}
	if err := writer.Flush(); err != nil {
		return err
	}
	if err := compressed.Close(); err != nil {
		return err
	}
	return file.Close()
}

func writeMatches(item fs.Item, result *cleanup.Result, encoder *json.Encoder) error {
	if m, ok := result.Match(item); ok && !m.Inherited {
		return encoder.Encode(match{item.GetPath(), m.Category, m.Confidence, m.Hint})
	}
	if item.IsDir() && len(result.Totals(item)) != 0 {
		for child := range item.GetFilesLocked(fs.SortByName, fs.SortAsc) {
			if err := writeMatches(child, result, encoder); err != nil {
				return err
			}
		}
	}
	return nil
}
