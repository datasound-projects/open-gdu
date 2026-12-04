package main

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"testing"

	"github.com/dundee/gdu/v5/pkg/analyze"
	"github.com/dundee/gdu/v5/pkg/cleanup"
	"github.com/dundee/gdu/v5/pkg/fs"
)

func TestScanReportsConfigurationAndPreservesHiddenEntries(t *testing.T) {
	fixture := t.TempDir()
	root := filepath.Join(fixture, "scan")
	ignored := filepath.Join(root, "private-fixtures")
	if err := os.MkdirAll(ignored, 0700); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(ignored, "secret.txt"), filepath.Join(root, ".hidden")} {
		if err := os.WriteFile(path, []byte("synthetic"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	output := filepath.Join(fixture, "measurements.json.gz")
	req := scanRequest{
		Protocol: protocol, Root: root, Export: output,
		Matches: filepath.Join(fixture, "matches.jsonl.gz"),
	}
	cfg := policy{IgnoreDirs: []string{ignored}, NoDelete: true}
	input, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var progress bytes.Buffer
	parsed, err := readScanRequest(bytes.NewReader(append(input, '\n')))
	if err != nil {
		t.Fatal(err)
	}
	if err := runScan(cfg, parsed, &progress); err != nil {
		t.Fatal(err)
	}
	var last reply[scanEvent]
	decoder := json.NewDecoder(&progress)
	for {
		var message reply[scanEvent]
		if err := decoder.Decode(&message); err == io.EOF {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		last = message
	}
	expected, err := cfg.review()
	if err != nil || last.Protocol != protocol || last.Value.Stage != "Complete" ||
		last.Value.Items != 2 || last.Value.Policy == nil || *last.Value.Policy != expected ||
		!last.Value.Policy.Blocked {
		t.Fatalf("invalid completed event: %+v (%v)", last, err)
	}
	file, err := os.Open(output)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	compressed, err := gzip.NewReader(file)
	if err != nil {
		t.Fatal(err)
	}
	defer compressed.Close()
	gdu, err := io.ReadAll(compressed)
	if err != nil || !bytes.Contains(gdu, []byte(".hidden")) || bytes.Contains(gdu, []byte("secret.txt")) {
		t.Fatalf("measured the wrong fixture: %s (%v)", gdu, err)
	}
}

func TestScanRequestRequiresOneJSONObjectPerLine(t *testing.T) {
	root := t.TempDir()
	data, err := json.Marshal(scanRequest{Protocol: protocol, Root: root, Export: root, Matches: root})
	if err != nil {
		t.Fatal(err)
	}
	for _, suffix := range []string{" {}", " null", " trailing"} {
		if _, err := readScanRequest(bytes.NewReader(append(data, suffix+"\n"...))); err == nil {
			t.Errorf("accepted unexpected request suffix %q", suffix)
		}
	}
	if _, err := readScanRequest(bytes.NewReader(append(data, " \t\r\n"...))); err != nil {
		t.Fatal(err)
	}
}

func TestClassifierVisitsEntriesBeyondOldCutoff(t *testing.T) {
	rootPath := t.TempDir()
	root := &analyze.Dir{
		File:     &analyze.File{Name: filepath.Base(rootPath)},
		BasePath: filepath.Dir(rootPath),
		Files:    make(fs.Files, 0, 350002),
	}
	for i := 0; i < 350001; i++ {
		root.AddFile(&analyze.File{Name: "item-" + strconv.Itoa(i) + ".txt", Parent: root})
	}
	model := &analyze.File{Name: "zz-model.gguf", Size: 4096, Usage: 4096, Parent: root}
	root.AddFile(model)
	result, err := classifyMetadata(cleanup.Config{}, filepath.Join(rootPath, "home"), root)
	if err != nil {
		t.Fatal(err)
	}
	if tag, ok := result.Match(model); !ok || tag.Category != cleanup.MLModel {
		t.Fatalf("last entry did not receive the native model tag: %v", tag)
	}
}

func TestScopedClassifierMatchesAllUpstreamCategories(t *testing.T) {
	for _, scope := range []string{"home", "workspace"} {
		t.Run(scope, func(t *testing.T) {
			fixture := t.TempDir()
			home := filepath.Join(fixture, "home")
			root := filepath.Join(fixture, scope)
			files := map[string]cleanup.Category{
				"project/target/output.o":     cleanup.BuildArtifact,
				"model.gguf":                  cleanup.MLModel,
				"project/local-generated.txt": cleanup.GitIgnored,
			}
			if scope == "home" {
				files[".cargo/registry/package.dat"] = cleanup.PackageCache
				files[".rustup/toolchains/sdk.pak"] = cleanup.Toolchain
				files["Library/Caches/TestApp/cache.dat"] = cleanup.AppCache
				files["Downloads/install.dmg"] = cleanup.Installer
			}
			put := func(name, data string) {
				t.Helper()
				path := filepath.Join(root, name)
				if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(data), 0600); err != nil {
					t.Fatal(err)
				}
			}
			for name := range files {
				put(name, "synthetic")
			}
			put("project/Cargo.toml", "[package]\nname = 'fixture'\n")
			put("project/.git/HEAD", "ref: refs/heads/main\n")
			put("project/.gitignore", "local-generated.txt\n")
			tree := analyze.CreateSeqAnalyzer().AnalyzeDir(root, func(_, _ string) bool { return false }, nil)
			tree.UpdateStats(make(fs.HardLinkedItems))
			cfg := cleanup.Config{Exclude: []string{filepath.Join(root, "project/target/protected")}}
			upstream, err := cleanup.NewClassifier(cfg, home)
			if err != nil {
				t.Fatal(err)
			}
			scoped, err := scanClassifier(cfg, home, root, nil)
			if err != nil {
				t.Fatal(err)
			}
			base, actual := upstream.Analyze(tree), scoped.Analyze(tree)
			seen := make(map[string]bool)
			var visit func(fs.Item)
			visit = func(item fs.Item) {
				want, expected := base.Match(item)
				got, tagged := actual.Match(item)
				if want != got || expected != tagged {
					t.Fatalf("classification differs for %s: %v, %v", item.GetPath(), want, got)
				}
				rel, err := filepath.Rel(root, item.GetPath())
				if err != nil {
					t.Fatal(err)
				}
				if category, ok := files[filepath.ToSlash(rel)]; ok {
					if !tagged || got.Category != category {
						t.Fatalf("%s: expected %s, got %v", rel, category, got)
					}
					seen[filepath.ToSlash(rel)] = true
				}
				if item.IsDir() {
					for child := range item.GetFilesLocked(fs.SortByName, fs.SortAsc) {
						visit(child)
					}
				}
			}
			visit(tree)
			if len(seen) != len(files) {
				t.Fatalf("found %d of %d category fixtures", len(seen), len(files))
			}
		})
	}
}

func TestMetadataClassificationLeavesGitignoreMeasurementsIntact(t *testing.T) {
	root := t.TempDir()
	for _, dir := range []string{".git", "target"} {
		if err := os.Mkdir(filepath.Join(root, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	for name, contents := range map[string]string{
		".gitignore":      "fixture.txt\n",
		"Cargo.toml":      "[package]\nname = 'sample'\n",
		"fixture.txt":     "synthetic",
		"target/output.o": "synthetic",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(contents), 0600); err != nil {
			t.Fatal(err)
		}
	}
	tree := analyze.CreateSeqAnalyzer().AnalyzeDir(root, func(_, _ string) bool { return false }, nil)
	tree.UpdateStats(make(fs.HardLinkedItems))
	count, bytes := tree.GetItemCount(), tree.GetUsage()
	result, err := classifyMetadata(cleanup.Config{}, root, tree)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for item := range tree.GetFilesLocked(fs.SortByName, fs.SortAsc) {
		seen[item.GetName()] = true
		tag, ok := result.Match(item)
		if item.GetName() == "fixture.txt" && ok {
			t.Fatalf("unexpected content-derived classification: %+v", tag)
		}
		if item.GetName() == "target" && (!ok || tag.Category != cleanup.BuildArtifact) {
			t.Fatalf("missing GDU Cargo classification: %+v", tag)
		}
	}
	if !seen[".gitignore"] || count != tree.GetItemCount() || bytes != tree.GetUsage() {
		t.Fatal("classification changed GDU measurements or names")
	}
}

func TestPrunedMetadataClassifierPreservesMatchesAndTotals(t *testing.T) {
	home := t.TempDir()
	root := filepath.Join(home, "Downloads")
	for _, file := range []string{
		"Cargo.toml", "target/nested/output.o", "folder.dmg/personal.txt",
		"install.dmg", "archive.tar.gz", "unrelated.gz", "NOTE.DMG",
		"models/local.gguf", "notes.txt", "named-dir/node_modules/ignored.txt",
	} {
		path := filepath.Join(root, file)
		if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("synthetic fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	cfg := cleanup.Config{
		Exclude: []string{filepath.Join(root, "target", "nested")},
		Rules:   []cleanup.Rule{{File: "*.txt", Category: cleanup.AppCache, Confidence: cleanup.Review}},
	}
	tree := analyze.CreateSeqAnalyzer().AnalyzeDir(root, func(_, _ string) bool { return false }, nil)
	tree.UpdateStats(make(fs.HardLinkedItems))
	unpruned, err := scanClassifier(cfg, home, root, nil)
	if err != nil {
		t.Fatal(err)
	}
	base := unpruned.Analyze(tree)
	actual, err := classifyMetadata(cfg, home, tree)
	if err != nil {
		t.Fatal(err)
	}
	var compare func(fs.Item)
	compare = func(item fs.Item) {
		want, wantFound := base.Match(item)
		got, gotFound := actual.Match(item)
		if wantFound != gotFound || want != got {
			t.Fatalf("match changed for %s: want %v, got %v", item.GetName(), want, got)
		}
		wantTotals, gotTotals := base.Totals(item), actual.Totals(item)
		if len(wantTotals) != len(gotTotals) {
			t.Fatalf("category count changed for %s", item.GetName())
		}
		for kind, size := range wantTotals {
			if gotTotals[kind] != size {
				t.Fatalf("allocation changed for %s", item.GetName())
			}
		}
		if item.IsDir() {
			for child := range item.GetFilesLocked(fs.SortByName, fs.SortAsc) {
				compare(child)
			}
		}
	}
	compare(tree)
}

func TestPolicyFileRejectsSymlinksAndOversizeContent(t *testing.T) {
	root := t.TempDir()
	file := filepath.Join(root, "fixture.yaml")
	if err := os.WriteFile(file, []byte("no-delete: true\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPolicyFile(file); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "linked.yaml")
	if err := os.Symlink(file, link); err == nil {
		if _, err := readPolicyFile(link); err == nil {
			t.Fatal("accepted a symlink")
		}
	}
	if err := os.Truncate(file, maxPolicyBytes+1); err != nil {
		t.Fatal(err)
	}
	if _, err := readPolicyFile(file); err == nil {
		t.Fatal("accepted oversized configuration")
	}
}
