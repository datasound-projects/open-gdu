//! An on-demand view of the existing GDU tree. No runtime is contacted here.
pub mod catalog;
#[cfg(target_os = "macos")]
pub mod docker;
#[cfg(target_os = "macos")]
pub mod ollama;
use crate::model::{Id, Index};
use anyhow::{Result, ensure};
use serde::Serialize;
use std::{
    cmp::Reverse,
    collections::BinaryHeap,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Role {
    Build,
    Cache,
    Dependency,
    Managed,
    Model,
    Data,
    Project,
}

impl Role {
    pub fn label(self) -> &'static str {
        match self {
            Self::Build => "Build artifacts",
            Self::Cache => "Cache",
            Self::Dependency => "Installed dependencies",
            Self::Managed => "Runtime-managed storage",
            Self::Model => "Model weights",
            Self::Data => "Dataset or experiment",
            Self::Project => "Project",
        }
    }

    pub fn advice(self) -> &'static str {
        match self {
            Self::Build => {
                "Check the upstream GDU hint. Rebuilding can take time and may require dependencies."
            }
            Self::Cache => {
                "Review the owning tool’s cleanup controls. Clearing a cache can trigger downloads or rebuilds."
            }
            Self::Dependency => {
                "Use the environment or package manager. Other projects may share these files."
            }
            Self::Managed => {
                "Use the owning runtime. Backing storage may contain shared images, volumes or user data."
            }
            Self::Model => {
                "Confirm the source and whether the model is reproducible. Local weights can include custom training."
            }
            Self::Data => {
                "Keep a verified copy. Datasets, checkpoints and experiment output can be irreplaceable."
            }
            Self::Project => {
                "Includes source and working data. Modification time does not establish whether a project is active."
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum Ecosystem {
    Containers,
    VirtualMachines,
    Python,
    Node,
    Rust,
    Go,
    Java,
    Xcode,
    Models,
    Experiments,
    Builds,
}

impl Ecosystem {
    pub const ALL: [Self; 11] = [
        Self::Containers,
        Self::VirtualMachines,
        Self::Python,
        Self::Node,
        Self::Rust,
        Self::Go,
        Self::Java,
        Self::Xcode,
        Self::Models,
        Self::Experiments,
        Self::Builds,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Containers => "Containers",
            Self::VirtualMachines => "Virtual machines",
            Self::Python => "Python",
            Self::Node => "Node.js",
            Self::Rust => "Rust",
            Self::Go => "Go",
            Self::Java => "JVM",
            Self::Xcode => "Apple development",
            Self::Models => "AI models",
            Self::Experiments => "Datasets & experiments",
            Self::Builds => "Other builds",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Resource {
    pub id: Id,
    pub role: Role,
    pub evidence: &'static str,
    pub project: Option<Id>,
}

pub struct Group {
    pub ecosystem: Ecosystem,
    pub count: usize,
    pub allocated: u64,
    pub apparent: u64,
    pub resources: Vec<Resource>,
}

pub struct Report {
    pub groups: Vec<Group>,
    pub projects: Vec<Id>,
}

pub const SAMPLE: usize = 64;

fn root_signals(index: &Index, id: Id) -> Option<&'static str> {
    let mut git = false;
    index
        .children(id)
        .find_map(|child| {
            let n = index.get(child);
            if n.unsafe_name || n.a.notreg {
                return None;
            }
            match n.a.name.as_str() {
                ".git" => {
                    git = true;
                    None
                }
                "Cargo.toml" => Some("Cargo manifest"),
                "package.json" => Some("Node package manifest"),
                "pyproject.toml" => Some("Python project manifest"),
                "go.mod" => Some("Go module manifest"),
                "pom.xml" | "build.gradle" | "build.gradle.kts" => Some("JVM build manifest"),
                "Package.swift" => Some("Swift package manifest"),
                _ => None,
            }
        })
        .or_else(|| git.then_some("Git repository marker"))
}

fn classify(
    index: &Index,
    id: Id,
    project: Option<&str>,
) -> Option<(Ecosystem, Role, &'static str)> {
    use Ecosystem::*;
    use Role::*;
    let node = index.get(id);
    let name = index.label(id);
    let parent = node.parent.map(|id| index.label(id));
    let around = |part: &str| {
        index.ancestors(id).skip(1).any(|id| {
            let name = index.label(id);
            name == part
                || (index.get(id).parent.is_none()
                    && Path::new(&index.get(id).a.name).iter().any(|p| p == part))
        })
    };
    if node.folder {
        let upstream = node.cleanup.and_then(|i| index.matches.get(i as usize));
        match name {
            "node_modules" => return Some((Node, Dependency, "Dependency directory name")),
            ".npm" | ".pnpm-store" => return Some((Node, Cache, "Package manager cache location")),
            "pnpm" | "yarn" | "Yarn" if around("Caches") || around(".cache") => {
                return Some((Node, Cache, "Known package manager cache"));
            }
            "pip" | "uv" if around("Caches") || around(".cache") => {
                return Some((Python, Cache, "Known Python package cache"));
            }
            "site-packages" => {
                return Some((Python, Dependency, "Python package install directory"));
            }
            ".conda" | "conda-meta" | "miniconda3" | "anaconda3" => {
                return Some((Python, Managed, "Conda environment or shared package store"));
            }
            "target" if project == Some("Cargo manifest") => {
                return Some((Rust, Build, "Cargo project manifest"));
            }
            "registry" | "git" if parent == Some(".cargo") => {
                return Some((Rust, Cache, "Cargo registry or Git cache"));
            }
            "pkg" if parent == Some("go") => return Some((Go, Managed, "Go package storage")),
            "go-build" if around("Caches") || around(".cache") => {
                return Some((Go, Cache, "Go build cache"));
            }
            ".gradle" => return Some((Java, Managed, "Gradle-managed storage")),
            "repository" if parent == Some(".m2") => {
                return Some((Java, Dependency, "Maven local repository"));
            }
            "DerivedData" if around("Xcode") => {
                return Some((Xcode, Build, "Xcode DerivedData location"));
            }
            "Archives" | "iOS DeviceSupport" | "watchOS DeviceSupport" if around("Xcode") => {
                return Some((Xcode, Data, "Xcode archive or device support location"));
            }
            "CoreSimulator" => return Some((Xcode, Managed, "CoreSimulator storage")),
            "Xcode.app" => return Some((Xcode, Managed, "Xcode application bundle")),
            "org.swift.swiftpm" => return Some((Xcode, Cache, "Swift Package Manager cache")),
            "com.docker.docker" if around("Containers") || around("Group Containers") => {
                return Some((Containers, Managed, "Docker Desktop container storage"));
            }
            ".minikube" | ".kind" => {
                return Some((Containers, Managed, "Local Kubernetes runtime files"));
            }
            "podman" if parent == Some("containers") => {
                return Some((Containers, Managed, "Podman-managed storage"));
            }
            "huggingface" | "modelscope" if around("Caches") || around(".cache") => {
                return Some((Models, Cache, "Model hub cache location"));
            }
            "models" if parent == Some(".ollama") || parent == Some(".lmstudio") => {
                return Some((
                    Models,
                    Managed,
                    "Runtime model store with possible shared blobs",
                ));
            }
            "checkpoints" | "wandb" | "lightning_logs" => {
                return Some((Experiments, Data, "Experiment directory naming convention"));
            }
            "build" | "dist" | "target"
                if upstream.is_some_and(|m| m.category == "build-artifact") =>
            {
                return Some((Builds, Build, "Upstream GDU build classification"));
            }
            _ => {}
        }
        if name.ends_with(".vmwarevm") || name.ends_with(".utm") || name.ends_with(".pvm") {
            return Some((VirtualMachines, Managed, "Virtual machine bundle format"));
        }
        if index.children(id).any(|child| {
            let n = index.get(child);
            !n.a.notreg && !n.unsafe_name && n.a.name == "pyvenv.cfg"
        }) {
            return Some((Python, Dependency, "Python virtual environment marker"));
        }
        return None;
    }
    let ext = Path::new(name).extension()?.to_str()?;
    if matches!(name, "Docker.raw" | "Docker.qcow2")
        && (around(".docker") || around("com.docker.docker"))
    {
        return Some((Containers, Managed, "Docker Desktop backing image"));
    }
    if matches!(ext, "qcow2" | "vmdk" | "vdi" | "vhdx" | "vhd") {
        return Some((VirtualMachines, Managed, "Virtual disk file extension"));
    }
    if matches!(ext, "gguf" | "safetensors" | "onnx" | "tflite" | "ggml") {
        return Some((Models, Model, "Model file extension"));
    }
    if matches!(
        ext,
        "ckpt" | "pt" | "pth" | "h5" | "keras" | "parquet" | "arrow" | "ipynb" | "tfrecord"
    ) {
        return Some((
            Experiments,
            Data,
            "Dataset, notebook or training format extension",
        ));
    }
    None
}

pub fn analyse(index: &Index, cancel: &AtomicBool) -> Result<Report> {
    let mut groups = Ecosystem::ALL
        .into_iter()
        .map(|ecosystem| Group {
            ecosystem,
            count: 0,
            allocated: 0,
            apparent: 0,
            resources: Vec::new(),
        })
        .collect::<Vec<_>>();
    let mut top: Vec<BinaryHeap<Reverse<(u64, Id, usize)>>> =
        (0..groups.len()).map(|_| BinaryHeap::new()).collect();
    let mut largest_projects = BinaryHeap::new();
    let mut projects = Vec::new();
    let mut current_project: Vec<(Id, Id, &'static str)> = Vec::new();
    let mut cursor = 0;
    let mut iterations = 0usize;
    while cursor < index.nodes.len() as Id {
        if iterations.is_multiple_of(1024) {
            ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        }
        iterations += 1;
        let id = cursor;
        let n = index.get(id);
        while current_project.last().is_some_and(|&(end, _, _)| id >= end) {
            current_project.pop();
        }
        if n.unsafe_name || n.a.read_error || n.a.notreg || n.a.hlnkc {
            cursor = n.end;
            continue;
        }
        let associated = current_project.last().copied();
        if let Some((ecosystem, role, evidence)) = classify(index, id, associated.map(|p| p.2)) {
            let group_number = ecosystem as usize;
            let group = &mut groups[group_number];
            group.count += 1;
            group.allocated = group.allocated.saturating_add(n.a.allocated);
            group.apparent = group.apparent.saturating_add(n.a.apparent);
            let heap = &mut top[group_number];
            let rank = Reverse((n.a.allocated, id, group.resources.len()));
            if heap.len() < SAMPLE {
                group.resources.push(Resource {
                    id,
                    role,
                    evidence,
                    project: associated.map(|p| p.1),
                });
                heap.push(rank);
            } else if heap.peek().is_some_and(|&low| rank < low) {
                let mut lowest = heap.peek_mut().unwrap();
                let slot = lowest.0.2;
                group.resources[slot] = Resource {
                    id,
                    role,
                    evidence,
                    project: associated.map(|p| p.1),
                };
                *lowest = Reverse((n.a.allocated, id, slot));
            }
            cursor = n.end;
            continue;
        }
        if n.folder
            && let Some(signal) = root_signals(index, id)
        {
            current_project.push((n.end, id, signal));
            let rank = Reverse((n.a.allocated, id));
            if largest_projects.len() < SAMPLE {
                largest_projects.push(rank);
            } else if largest_projects.peek().is_some_and(|&low| rank < low) {
                *largest_projects.peek_mut().unwrap() = rank;
            }
        }
        cursor += 1;
    }
    for group in &mut groups {
        group
            .resources
            .sort_unstable_by_key(|r| Reverse((index.get(r.id).a.allocated, r.id)));
    }
    projects.extend(
        largest_projects
            .into_sorted_vec()
            .into_iter()
            .map(|Reverse((_, id))| id),
    );
    groups.retain(|group| group.count != 0);
    groups.sort_unstable_by_key(|g| Reverse(g.allocated));
    Ok(Report { groups, projects })
}
