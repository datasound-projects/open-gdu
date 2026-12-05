//! Detailed, read-only classification of one GDU index. Entries reference the
//! existing tree and never copy file paths or traverse the live filesystem.
pub(crate) mod metadata;
use super::{Ecosystem, Role, classify, root_signals};
use crate::model::{Id, Index};
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    path::{Component, Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub enum Module {
    Coding,
    Models,
    Data,
    #[default]
    Projects,
    Infrastructure,
}

impl Module {
    pub const ALL: [Self; 5] = [
        Self::Coding,
        Self::Models,
        Self::Data,
        Self::Projects,
        Self::Infrastructure,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Coding => "AI coding tools",
            Self::Models => "AI models",
            Self::Data => "Datasets",
            Self::Projects => "Development",
            Self::Infrastructure => "Infrastructure",
        }
    }

    pub fn provider_history_key(self, provider: &str) -> String {
        // Saved scans use the original module name in their provider keys.
        let name = match self {
            Self::Data => "Data science",
            _ => self.label(),
        };
        format!("{name} · {provider}")
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Rule {
    pub root: PathBuf,
    pub provider: String,
    pub module: Module,
}

impl Rule {
    pub const LIMIT: usize = 64;

    pub fn valid(&self) -> bool {
        self.root.is_absolute()
            && self.root.parent().is_some()
            && !self.root.components().any(|p| p == Component::ParentDir)
            && !self.provider.trim().is_empty()
            && self.provider.len() <= 96
            && !self.provider.chars().any(char::is_control)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub enum Kind {
    Cache,
    History,
    Logs,
    Configuration,
    Private,
    Build,
    Dependencies,
    Git,
    Source,
    Weight,
    Blob,
    Partial,
    Revision,
    Dataset,
    Experiment,
    Managed,
    VirtualDisk,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Cache => "Cache or index",
            Self::History => "Sessions & history",
            Self::Logs => "Logs",
            Self::Configuration => "Configuration",
            Self::Private => "Private account data",
            Self::Build => "Build output",
            Self::Dependencies => "Dependencies",
            Self::Git => "Git history & metadata",
            Self::Source => "Source & project data",
            Self::Weight => "Model weights",
            Self::Blob => "Shared store blob",
            Self::Partial => "Partial download candidate",
            Self::Revision => "Model revision store",
            Self::Dataset => "Dataset or notebook",
            Self::Experiment => "Checkpoint or experiment",
            Self::Managed => "Managed runtime storage",
            Self::VirtualDisk => "Virtual disk image",
        }
    }

    pub fn private(self) -> bool {
        matches!(self, Self::History | Self::Configuration | Self::Private)
    }
}

const PROVIDERS: &[(&str, Module)] = &[
    ("Codex", Module::Coding),
    ("Claude Code", Module::Coding),
    ("Cursor", Module::Coding),
    ("Windsurf", Module::Coding),
    ("Gemini CLI", Module::Coding),
    ("GitHub Copilot", Module::Coding),
    ("Cline", Module::Coding),
    ("Roo Code", Module::Coding),
    ("Aider", Module::Coding),
    ("OpenCode", Module::Coding),
    ("Ollama", Module::Models),
    ("LM Studio", Module::Models),
    ("Hugging Face", Module::Models),
    ("MLX", Module::Models),
    ("llama.cpp", Module::Models),
    ("GPT4All", Module::Models),
    ("PyTorch", Module::Models),
    ("Docker", Module::Infrastructure),
    ("Podman", Module::Infrastructure),
    ("Kubernetes", Module::Infrastructure),
    ("Virtual machines", Module::Infrastructure),
    ("Local databases", Module::Infrastructure),
    ("Other model files", Module::Models),
    ("Projects and toolchains", Module::Projects),
    ("Datasets and training", Module::Data),
    ("Colima", Module::Infrastructure),
    ("OrbStack", Module::Infrastructure),
    ("Rancher Desktop", Module::Infrastructure),
    ("Lima", Module::Infrastructure),
];

const OTHER_MODELS: u16 = 22;
const DEVELOPMENT: u16 = 23;
const DATA: u16 = 24;

fn provider(parent: &str, name: &str) -> Option<u16> {
    Some(match (parent, name) {
        (_, ".codex") => 0,
        (_, ".claude") => 1,
        (_, ".cursor") | ("Application Support" | "Caches", "Cursor") => 2,
        (".codeium", "windsurf") | ("Application Support" | "Caches", "Windsurf") => 3,
        (_, ".gemini") => 4,
        (_, ".copilot") | ("globalStorage", "github.copilot-chat" | "github.copilot") => 5,
        (_, ".cline") | ("globalStorage", "saoudrizwan.claude-dev" | "cline.cline") => 6,
        (_, ".roo") | ("globalStorage", "rooveterinaryinc.roo-cline") => 7,
        (
            _,
            ".aider"
            | ".aider.chat.history.md"
            | ".aider.input.history"
            | ".aider.conf.yml"
            | ".aider.tags.cache.v4",
        ) => 8,
        (_, ".opencode") | ("share" | ".config" | ".cache", "opencode") => 9,
        (_, ".ollama") => 10,
        (_, ".lmstudio" | ".cache-lm-studio")
        | ("Application Support", "LM Studio")
        | (".cache", "lm-studio") => 11,
        (".cache" | "Caches", "huggingface") => 12,
        (".cache" | "Caches", "mlx" | "mlx-lm") => 13,
        (".cache" | "Caches", "llama.cpp") => 14,
        ("nomic.ai" | "Application Support" | "share", "GPT4All") => 15,
        (".cache" | "Caches", "torch") => 16,
        ("Containers" | "Group Containers", "com.docker.docker" | "group.com.docker")
        | (_, ".docker") => 17,
        ("containers", "podman") | (_, ".podman") => 18,
        (_, ".colima") => 25,
        (_, ".orbstack") | ("Group Containers", "HUAQ24HBR6.dev.orbstack") => 26,
        (_, ".rd") | ("Application Support" | "Caches", "rancher-desktop") => 27,
        (_, ".lima") => 28,
        (_, ".minikube" | ".kind" | ".kube" | ".k3d") => 19,
        _ if parent == "extensions" && name.starts_with("github.copilot-") => 5,
        _ if parent == "extensions" && name.starts_with("saoudrizwan.claude-dev-") => 6,
        _ if parent == "extensions" && name.starts_with("rooveterinaryinc.roo-cline-") => 7,
        _ => return None,
    })
}

fn role(name: &str, module: Module) -> Option<Kind> {
    let ext = name.rsplit_once('.').map_or("", |(_, ext)| ext);
    let private = matches!(
        name,
        "auth.json"
            | "oauth_creds.json"
            | "credentials.json"
            | ".credentials.json"
            | "secrets"
            | "auth"
            | "tokens"
            | ".env"
            | "Local Storage"
            | "Session Storage"
    );
    if private {
        return Some(Kind::Private);
    }
    match module {
        Module::Coding => match name {
            "sessions"
            | "session-state"
            | "archived_sessions"
            | "history"
            | "History"
            | "chats"
            | "transcripts"
            | "tasks"
            | "projects"
            | ".aider.chat.history.md"
            | ".aider.input.history" => Some(Kind::History),
            "logs" | "log" | "debug" if ext.is_empty() => Some(Kind::Logs),
            "Cache"
            | "Code Cache"
            | "GPUCache"
            | "CachedData"
            | "cache"
            | "workspaceStorage"
            | "indexes"
            | ".aider.tags.cache.v4" => Some(Kind::Cache),
            "extensions" | "plugins" => Some(Kind::Dependencies),
            "tmp" | "temp" | "worktrees" => Some(Kind::Source),
            "config" | "config.toml" | "settings.json" | "User" | ".aider.conf.yml" => {
                Some(Kind::Configuration)
            }
            _ if ext == "log" => Some(Kind::Logs),
            _ if name.starts_with("state.vscdb") => Some(Kind::Private),
            _ => None,
        },
        Module::Models => match name {
            "blobs" => Some(Kind::Blob),
            "manifests" | "refs" | "snapshots" => Some(Kind::Revision),
            _ if ext.eq_ignore_ascii_case("incomplete")
                || (name.starts_with("sha256-") && name.contains("-partial")) =>
            {
                Some(Kind::Partial)
            }
            _ if model_format(name).is_some() => Some(Kind::Weight),
            _ => None,
        },
        Module::Data | Module::Projects => match name {
            ".git" => Some(Kind::Git),
            "data" | "datasets" if module == Module::Data => Some(Kind::Dataset),
            "checkpoints" | "mlruns" | "mlartifacts" | "wandb" | "lightning_logs" => {
                Some(Kind::Experiment)
            }
            _ if matches!(
                ext,
                "parquet" | "arrow" | "hdf5" | "h5" | "ipynb" | "tfrecord"
            ) =>
            {
                Some(Kind::Dataset)
            }
            _ if matches!(ext, "csv" | "tsv" | "duckdb" | "sqlite") && module == Module::Data => {
                Some(Kind::Dataset)
            }
            _ => None,
        },
        Module::Infrastructure => match name {
            "Docker.raw" | "Docker.qcow2" | "diffdisk" | "basedisk" | "datadisk" => {
                Some(Kind::VirtualDisk)
            }
            _ if matches!(ext, "qcow2" | "vmdk" | "vdi" | "vhdx") => Some(Kind::VirtualDisk),
            _ => None,
        },
    }
}

pub(crate) fn rescue_role(
    parent: &str,
    label: &str,
    inherited: Option<(Module, Option<Kind>)>,
) -> Option<(Module, Option<Kind>)> {
    let scope = provider(parent, label)
        .map(|id| (PROVIDERS[id as usize].1, None))
        .or(inherited)?;
    Some((scope.0, role(label, scope.0).or(scope.1)))
}

pub fn model_format(name: &str) -> Option<&'static str> {
    let (_, ext) = name.rsplit_once('.')?;
    [
        ("gguf", "GGUF"),
        ("ggml", "GGML"),
        ("safetensors", "SafeTensors"),
        ("onnx", "ONNX"),
        ("pt", "PyTorch"),
        ("pth", "PyTorch"),
        ("ckpt", "Checkpoint"),
        ("tflite", "TensorFlow Lite"),
        ("mlmodel", "Core ML"),
        ("mlx", "MLX"),
    ]
    .into_iter()
    .find_map(|(key, label)| ext.eq_ignore_ascii_case(key).then_some(label))
}

#[derive(Clone, Copy, Debug, Default)]
pub struct Footprint {
    pub allocated: u64,
    pub apparent: u64,
    pub files: u64,
}

impl Footprint {
    fn add(&mut self, item: Self) {
        self.allocated = self.allocated.saturating_add(item.allocated);
        self.apparent = self.apparent.saturating_add(item.apparent);
        self.files += item.files;
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Entry {
    pub id: Id,
    pub provider: u16,
    pub kind: Kind,
    pub project: Option<Id>,
    pub measured: Footprint,
}

pub struct Catalog {
    pub entries: Vec<Entry>,
    pub projects: BTreeMap<Id, Footprint>,
    pub modules: [Footprint; 5],
    pub providers: BTreeMap<u16, Footprint>,
    rules: Vec<Rule>,
}

impl Catalog {
    pub fn standalone_model(provider: u16) -> bool {
        provider == OTHER_MODELS
    }

    pub fn is_builtin(id: u16) -> bool {
        usize::from(id) < PROVIDERS.len()
    }

    pub fn provider(&self, id: u16) -> (&str, Module) {
        let id = usize::from(id);
        if let Some(&provider) = PROVIDERS.get(id) {
            provider
        } else {
            let p = &self.rules[id - PROVIDERS.len()];
            (&p.provider, p.module)
        }
    }

    pub fn provider_totals(&self) -> BTreeMap<String, u64> {
        let mut totals = BTreeMap::new();
        for (&provider, bytes) in &self.providers {
            let (name, module) = self.provider(provider);
            let total = totals
                .entry(module.provider_history_key(name))
                .or_insert(0u64);
            *total = total.saturating_add(bytes.allocated);
        }
        totals
    }

    fn push(&mut self, entry: Entry) {
        let module = self.provider(entry.provider).1;
        self.modules[module as usize].add(entry.measured);
        self.providers
            .entry(entry.provider)
            .or_default()
            .add(entry.measured);
        if let Some(id) = entry.project {
            self.projects.entry(id).or_default().add(entry.measured);
        }
        self.entries.push(entry);
    }
}

#[derive(Clone, Copy, Default)]
struct Scope {
    provider: Option<u16>,
    role: Option<Kind>,
    project: Option<Id>,
    signal: Option<&'static str>,
    owner: Option<Id>,
}

fn ecosystem_provider(eco: Ecosystem) -> u16 {
    match eco {
        Ecosystem::Containers => 17,
        Ecosystem::VirtualMachines => 20,
        Ecosystem::Models => OTHER_MODELS,
        Ecosystem::Experiments => DATA,
        _ => DEVELOPMENT,
    }
}

pub fn build(index: &Index, rules: &[Rule], cancel: &AtomicBool) -> Result<Catalog> {
    classify_files(index, rules, cancel, true, |_, _, _, _, _, _| {})
}

pub(crate) fn visit_files(
    index: &Index,
    rules: &[Rule],
    cancel: &AtomicBool,
    visit: impl FnMut(Id, u16, &str, Module, Kind, Option<Id>),
) -> Result<()> {
    classify_files(index, rules, cancel, false, visit).map(|_| ())
}

fn classify_files(
    index: &Index,
    rules: &[Rule],
    cancel: &AtomicBool,
    summarize: bool,
    mut visit: impl FnMut(Id, u16, &str, Module, Kind, Option<Id>),
) -> Result<Catalog> {
    let rules: Vec<_> = rules
        .iter()
        .filter(|r| r.valid())
        .take(Rule::LIMIT)
        .cloned()
        .collect();
    let mut custom = HashMap::new();
    for (i, rule) in rules.iter().enumerate() {
        let mut insert = |id| {
            let specificity = rule.root.components().count();
            let entry = custom.entry(id).or_insert((0, 0));
            if specificity >= entry.0 {
                *entry = (specificity, (PROVIDERS.len() + i) as u16);
            }
        };
        if let Some(id) = index
            .find_alias(&rule.root)
            .filter(|&i| index.get(i).folder)
        {
            insert(id);
        }
        for &root in &index.roots {
            if Path::new(&index.get(root).a.name).starts_with(&rule.root) {
                insert(root);
            }
        }
    }
    let mut result = Catalog {
        entries: Vec::new(),
        projects: BTreeMap::new(),
        modules: [Footprint::default(); 5],
        providers: BTreeMap::new(),
        rules,
    };
    // Only one aggregate bucket may own any particular regular file.
    let mut aggregates = HashMap::<(Id, u16, Kind, Option<Id>), Footprint>::new();
    let mut stack = Vec::new();
    let mut id = 0;
    while id < index.nodes.len() as Id {
        ensure!(
            !id.is_multiple_of(1024) || !cancel.load(Ordering::Relaxed),
            "Cancelled"
        );
        let node = index.get(id);
        while stack.last().is_some_and(|&(end, _)| id >= end) {
            stack.pop();
        }
        if node.unsafe_name || node.a.notreg {
            id = node.end;
            continue;
        }
        let mut scope: Scope = stack.last().map_or(Scope::default(), |&(_, scope)| scope);
        let name = index.label(id);
        let parent = node.parent.map_or("", |p| index.label(p));
        if node.parent.is_none() {
            let mut previous = "";
            for component in Path::new(&node.a.name).iter().filter_map(|s| s.to_str()) {
                if let Some(p) = provider(previous, component) {
                    scope.provider = Some(p);
                    scope.role = None;
                }
                if let Some((_, module)) = scope.provider.map(|p| result.provider(p))
                    && let Some(kind) = role(component, module)
                {
                    scope.role = Some(kind);
                }
                previous = component;
            }
        }
        if let Some(p) = custom.get(&id).map(|&(_, p)| p).or_else(|| {
            scope
                .provider
                .is_none()
                .then(|| provider(parent, name))
                .flatten()
        }) {
            scope.provider = Some(p);
            scope.role = None;
            scope.owner = Some(id);
        }
        if node.folder
            && scope.provider.is_none()
            && let Some(signal) = root_signals(index, id)
        {
            scope.project = Some(id);
            scope.owner = Some(id);
            scope.signal = Some(signal);
            if summarize {
                result.projects.entry(id).or_default();
            }
        }
        let found = scope
            .provider
            .is_none()
            .then(|| {
                classify(index, id, scope.signal).or_else(|| {
                    (scope.project.is_some()
                        && node.folder
                        && matches!(name, "data" | "datasets" | "mlruns" | "mlartifacts"))
                    .then_some((Ecosystem::Experiments, Role::Data, "Project data directory"))
                })
            })
            .flatten();
        let p = scope
            .provider
            .or_else(|| found.map(|(e, _, _)| ecosystem_provider(e)))
            .or_else(|| {
                model_format(name)
                    .filter(|_| !node.folder)
                    .map(|_| OTHER_MODELS)
            })
            .or_else(|| {
                (!node.folder
                    && (name.ends_with(".duckdb")
                        || name.ends_with(".sqlite")
                        || name.ends_with(".sqlite3")))
                .then_some(21)
            })
            .or_else(|| (scope.project.is_some() || name == ".git").then_some(DEVELOPMENT));
        if let Some(p) = p {
            let module = result.provider(p).1;
            let override_role = role(name, module);
            let own_role = override_role.or_else(|| {
                found.map(|(_, role, _)| match role {
                    Role::Build => Kind::Build,
                    Role::Cache if module != Module::Models => Kind::Cache,
                    Role::Dependency => Kind::Dependencies,
                    Role::Model => Kind::Weight,
                    Role::Data if node.folder => Kind::Experiment,
                    Role::Data => Kind::Dataset,
                    Role::Project => Kind::Source,
                    _ => Kind::Managed,
                })
            });
            let kind = if matches!(scope.role, Some(Kind::History | Kind::Private))
                || matches!(scope.role, Some(Kind::Blob)) && override_role != Some(Kind::Partial)
            {
                scope.role.unwrap()
            } else {
                own_role.or(scope.role).unwrap_or(match module {
                    Module::Coding => Kind::Configuration,
                    Module::Projects => Kind::Source,
                    _ => Kind::Managed,
                })
            };
            if node.folder {
                // Keep scanning inside provider roots and nested project boundaries.
                // A generic project is only a fallback, so its children can acquire other roles.
                if p != DEVELOPMENT || own_role.is_some() {
                    scope.provider = Some(p);
                    scope.role = own_role.or(scope.role);
                }
                if own_role.is_some() || scope.owner.is_none() {
                    scope.owner = Some(id);
                }
                if summarize
                    && module == Module::Models
                    && kind == Kind::Revision
                    && parent == "snapshots"
                    && (40..=64).contains(&name.len())
                    && name.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    result.push(Entry {
                        id,
                        provider: p,
                        kind,
                        project: scope.project,
                        measured: Footprint::default(),
                    });
                }
            } else if !node.a.read_error {
                visit(id, p, result.provider(p).0, module, kind, scope.project);
                if !summarize || node.a.duplicate_link {
                    id += 1;
                    continue;
                }
                let measured = Footprint {
                    allocated: node.a.counted_allocation(),
                    apparent: node.a.apparent,
                    files: 1,
                };
                // Model files are individually addressable. Other storage is grouped
                // at its evidence boundary to keep large caches inexpensive to browse.
                if let Some(owner) = scope.owner.filter(|_| {
                    !matches!(
                        kind,
                        Kind::Weight
                            | Kind::Partial
                            | Kind::Dataset
                            | Kind::Revision
                            | Kind::VirtualDisk
                    )
                }) {
                    aggregates
                        .entry((owner, p, kind, scope.project))
                        .or_default()
                        .add(measured);
                } else {
                    result.push(Entry {
                        id,
                        provider: p,
                        kind,
                        project: scope.project,
                        measured,
                    });
                }
            }
        }
        if node.folder {
            stack.push((node.end, scope));
        }
        id += 1;
    }
    ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
    for ((id, provider, kind, project), measured) in aggregates {
        result.push(Entry {
            id,
            provider,
            kind,
            project,
            measured,
        });
    }
    result.entries.sort_unstable_by_key(|r| {
        (
            std::cmp::Reverse(r.measured.allocated),
            r.id,
            r.provider,
            r.kind,
        )
    });
    Ok(result)
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::{gdu, model::Settings};
    use std::{fs, os::unix::fs::symlink};

    #[test]
    fn providers_are_classified_without_opening_private_contents_or_following_links() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        let rows = [
            (".codex/sessions/run.jsonl", "Codex", Kind::History),
            (".codex/log/ui.log", "Codex", Kind::Logs),
            (".codex/cache/item", "Codex", Kind::Cache),
            (".codex/auth.json", "Codex", Kind::Private),
            (".claude/projects/chat", "Claude Code", Kind::History),
            (".cursor/extensions/item", "Cursor", Kind::Dependencies),
            (".codeium/windsurf/cache/item", "Windsurf", Kind::Cache),
            (".gemini/oauth_creds.json", "Gemini CLI", Kind::Private),
            (
                ".copilot/session-state/session",
                "GitHub Copilot",
                Kind::History,
            ),
            (
                ".vscode/globalStorage/saoudrizwan.claude-dev/tasks/job",
                "Cline",
                Kind::History,
            ),
            (
                ".vscode/globalStorage/rooveterinaryinc.roo-cline/settings.json",
                "Roo Code",
                Kind::Configuration,
            ),
            (".aider.chat.history.md", "Aider", Kind::History),
            (".local/share/opencode/logs/entry", "OpenCode", Kind::Logs),
            (".ollama/models/blobs/sha256-123", "Ollama", Kind::Blob),
            (
                ".ollama/models/blobs/sha256-456-partial",
                "Ollama",
                Kind::Partial,
            ),
            (
                ".cache/huggingface/hub/models--team--model/blobs/actual",
                "Hugging Face",
                Kind::Blob,
            ),
            (".lmstudio/models/team/name.gguf", "LM Studio", Kind::Weight),
            (".cache/mlx/weights.safetensors", "MLX", Kind::Weight),
            (".cache/llama.cpp/weights.gguf", "llama.cpp", Kind::Weight),
            (
                "Library/Application Support/nomic.ai/GPT4All/sample.gguf",
                "GPT4All",
                Kind::Weight,
            ),
            (".cache/torch/hub/model.pth", "PyTorch", Kind::Weight),
            (
                "Library/Containers/com.docker.docker/Data/virtual/Docker.raw",
                "Docker",
                Kind::VirtualDisk,
            ),
            (
                ".local/share/containers/podman/machine/disk",
                "Podman",
                Kind::Managed,
            ),
            (
                ".colima/_lima/colima-work/diffdisk",
                "Colima",
                Kind::VirtualDisk,
            ),
            (".lima/build/basedisk", "Lima", Kind::VirtualDisk),
            (
                "Library/Application Support/rancher-desktop/lima/0/diffdisk",
                "Rancher Desktop",
                Kind::VirtualDisk,
            ),
            (".orbstack/data/data.img", "OrbStack", Kind::Managed),
            (".minikube/machines/disk", "Kubernetes", Kind::Managed),
            ("docs/demo.sqlite", "Local databases", Kind::Managed),
        ];
        for (path, _, _) in rows {
            let path = root.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"synthetic observation").unwrap();
        }
        let blob = ".cache/huggingface/hub/models--team--model/blobs/actual";
        let alias = root.join(".cache/huggingface/hub/models--team--model/snapshots/r1/alias.gguf");
        fs::create_dir_all(alias.parent().unwrap()).unwrap();
        symlink(root.join(blob), &alias).unwrap();
        let hardlink = root.join(".ollama/models/blobs/hardlink");
        fs::hard_link(root.join(".ollama/models/blobs/sha256-123"), &hardlink).unwrap();
        let cancel = AtomicBool::new(false);
        let scan = gdu::scan(vec![root.clone()], Settings::default(), &cancel, |_| {}).unwrap();
        let report = build(&scan.index, &[], &cancel).unwrap();
        for (path, provider, kind) in rows {
            let id = scan.index.find(&root.join(path)).unwrap();
            assert!(
                report.entries.iter().any(|e| e.kind == kind
                    && report.provider(e.provider).0 == provider
                    && (e.id == id || scan.index.ancestors(id).any(|ancestor| ancestor == e.id))),
                "{provider}: {} was not classified",
                kind.label()
            );
        }
        let managed = scan
            .index
            .find(&root.join(".ollama/models/blobs/sha256-123"))
            .unwrap();
        assert!(crate::operations::restriction(&scan, managed, &scan.settings).is_err());
        assert_eq!(
            report.modules.iter().map(|m| m.files).sum::<u64>(),
            rows.len() as u64
        );
        assert_eq!(
            report.modules.iter().map(|m| m.apparent).sum::<u64>(),
            rows.len() as u64 * 21
        );
    }

    #[test]
    fn projects_and_custom_rules_account_for_nested_storage_once() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().canonicalize().unwrap();
        for path in [
            "outer/Cargo.toml",
            "outer/target/a",
            "outer/nested/.git/objects/data",
            "outer/nested/datasets/train.csv",
            "outer/nested/custom/weights.gguf",
        ] {
            let path = root.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, b"one").unwrap();
        }
        let cancel = AtomicBool::new(false);
        let scan = gdu::scan(vec![root.clone()], Settings::default(), &cancel, |_| {}).unwrap();
        let rules = [Rule {
            root: root.join("outer/nested/custom"),
            provider: "Private mirror".into(),
            module: Module::Models,
        }];
        let report = build(&scan.index, &rules, &cancel).unwrap();
        let outer = scan.index.find(&root.join("outer")).unwrap();
        let inner = scan.index.find(&root.join("outer/nested")).unwrap();
        assert_eq!(report.projects[&outer].files, 2);
        assert_eq!(report.projects[&inner].files, 3);
        assert_eq!(report.modules[Module::Data as usize].files, 1);
        assert_eq!(Module::Data.label(), "Datasets");
        assert_eq!(
            report
                .provider_totals()
                .get("Data science · Datasets and training"),
            Some(&report.modules[Module::Data as usize].allocated)
        );
        assert!(
            report
                .entries
                .iter()
                .any(|e| report.provider(e.provider).0 == "Private mirror")
        );
        assert_eq!(report.modules.iter().map(|m| m.apparent).sum::<u64>(), 15);
        let model = scan
            .index
            .find(&root.join("outer/nested/custom/weights.gguf"))
            .unwrap();
        let policy = Settings {
            workspace_rules: rules.to_vec(),
            ..Settings::default()
        };
        assert!(crate::operations::restriction(&scan, model, &policy).is_err());
        assert!(build(&scan.index, &rules, &AtomicBool::new(true)).is_err());
    }
}
