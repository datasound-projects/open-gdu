//! Read-only disk usage from the selected local Docker-compatible engine.
use anyhow::{Context, Result, ensure};
use serde::Deserialize;
use std::{
    fs,
    io::Read,
    os::unix::fs::{FileTypeExt, MetadataExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

#[derive(Debug)]
pub struct Usage {
    pub layers: Option<u64>,
    pub rows: [Vec<Resource>; 4],
    pub source: String,
    pub observed: i64,
}

#[derive(Debug)]
pub struct Resource {
    pub name: String,
    pub detail: String,
    pub bytes: Option<u64>,
    pub shared: Option<u64>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct DiskUsage {
    layers_size: Option<i64>,
    images: Option<Vec<Image>>,
    containers: Option<Vec<Container>>,
    volumes: Option<Vec<Volume>>,
    build_cache: Option<Vec<Cache>>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Image {
    #[serde(rename = "Id")]
    id: String,
    repo_tags: Option<Vec<String>>,
    repo_digests: Option<Vec<String>>,
    size: Option<i64>,
    shared_size: Option<i64>,
}

#[derive(Deserialize)]
struct Container {
    #[serde(rename = "Id")]
    id: String,
    #[serde(rename = "Names")]
    names: Option<Vec<String>>,
    #[serde(rename = "SizeRw")]
    size_rw: Option<i64>,
    #[serde(rename = "Image")]
    image: Option<String>,
    #[serde(rename = "State")]
    state: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct Volume {
    name: String,
    usage_data: Option<VolumeBytes>,
}

#[derive(Deserialize)]
#[serde(rename_all = "PascalCase")]
struct VolumeBytes {
    size: Option<i64>,
    ref_count: Option<i64>,
}

#[derive(Deserialize)]
struct Cache {
    #[serde(rename = "ID")]
    id: String,
    #[serde(rename = "Size")]
    size: Option<i64>,
    #[serde(rename = "Shared")]
    shared: Option<bool>,
    #[serde(rename = "Type")]
    kind: Option<String>,
    #[serde(rename = "InUse")]
    in_use: Option<bool>,
}

fn bytes(raw: Option<i64>) -> Option<u64> {
    u64::try_from(raw?).ok()
}

fn parse(payload: &[u8]) -> Result<Usage> {
    let DiskUsage {
        layers_size,
        images,
        containers,
        volumes,
        build_cache,
    } = serde_json::from_slice(payload).context("Docker returned unrecognised disk-usage data")?;
    ensure!(
        layers_size.is_some()
            || images.is_some()
            || containers.is_some()
            || volumes.is_some()
            || build_cache.is_some(),
        "Docker returned no disk-usage fields"
    );
    let mut rows: [Vec<Resource>; 4] = Default::default();
    let mut add = |group: usize, name: &str, detail: String, size, shared| {
        rows[group].push(Resource {
            name: crate::inspection::clean(name, 255),
            detail: crate::inspection::clean(&detail, 512),
            bytes: bytes(size),
            shared: bytes(shared),
        });
    };
    for item in images.into_iter().flatten() {
        let tags = item
            .repo_tags
            .unwrap_or_default()
            .into_iter()
            .filter(|s| !s.is_empty() && s != "<none>:<none>")
            .collect::<Vec<_>>();
        let digests = item.repo_digests.unwrap_or_default();
        let label = tags.first().or_else(|| digests.first()).unwrap_or(&item.id);
        let mut detail = item.id.clone();
        for alias in tags.iter().skip(1) {
            detail.push_str(" · ");
            detail.push_str(alias);
        }
        add(0, label, detail, item.size, item.shared_size);
    }
    for item in containers.into_iter().flatten() {
        let names = item.names.unwrap_or_default();
        let label = names
            .first()
            .map_or(item.id.as_str(), |s| s.trim_start_matches('/'));
        let detail = [item.image, item.state]
            .into_iter()
            .flatten()
            .collect::<Vec<_>>()
            .join(" · ");
        add(1, label, detail, item.size_rw, None);
    }
    for item in volumes.into_iter().flatten() {
        let usage = item.usage_data;
        let refs = usage.as_ref().and_then(|u| bytes(u.ref_count));
        add(
            2,
            &item.name,
            refs.map_or(String::new(), |n| format!("{n} container references")),
            usage.and_then(|u| u.size),
            None,
        );
    }
    for item in build_cache.into_iter().flatten() {
        let mut details = Vec::new();
        if let Some(kind) = item.kind.as_deref() {
            details.push(kind);
        }
        if item.shared == Some(true) {
            details.push("shared");
        }
        if item.in_use == Some(true) {
            details.push("in use");
        }
        add(3, &item.id, details.join(" · "), item.size, None);
    }
    for group in &mut rows {
        group.sort_unstable_by(|a, b| b.bytes.cmp(&a.bytes).then_with(|| a.name.cmp(&b.name)));
    }
    Ok(Usage {
        layers: bytes(layers_size),
        rows,
        source: String::new(),
        observed: crate::model::now(),
    })
}

fn local_host(host: &str) -> Result<PathBuf> {
    let path = host
        .strip_prefix("unix://")
        .map(Path::new)
        .filter(|p| p.is_absolute())
        .context("Choose a local Unix-socket Docker context to inspect storage on this Mac")?;
    Ok(path.to_owned())
}

fn config_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    const LIMIT: u64 = 1 << 20;
    let stat = crate::platform::check_chain(path)?;
    ensure!(
        stat.is_file() && stat.uid() == unsafe { libc::geteuid() } && stat.len() <= LIMIT,
        "Expected a small Docker configuration file owned by the current user"
    );
    let file = crate::platform::open_checked(path, &crate::platform::live_fingerprint(&stat))?;
    let mut bytes = Vec::new();
    file.take(LIMIT + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= LIMIT,
        "Docker configuration exceeds the read limit"
    );
    serde_json::from_slice(&bytes).context("Could not read the Docker context configuration")
}

fn context_file(config: &Path, name: &str) -> PathBuf {
    let hash = ring::digest::digest(&ring::digest::SHA256, name.as_bytes());
    let id: String = hash.as_ref().iter().map(|b| format!("{b:02x}")).collect();
    config.join("contexts/meta").join(id).join("meta.json")
}

fn socket_location(
    home: &Path,
    config: &Path,
    context: Option<&str>,
    host: Option<&str>,
) -> Result<(PathBuf, String)> {
    #[derive(Deserialize)]
    struct Config {
        #[serde(rename = "currentContext")]
        current: Option<String>,
    }
    let context = context.filter(|s| !s.is_empty());
    let selected = if let Some(name) = context {
        Some(name.to_owned())
    } else if let Some(host) = host.filter(|s| !s.is_empty()) {
        return Ok((local_host(host)?, "DOCKER_HOST".into()));
    } else {
        let file = config.join("config.json");
        if file.try_exists()? {
            config_json::<Config>(&file)?.current
        } else {
            None
        }
    };
    if let Some(name) = selected
        .as_deref()
        .filter(|n| !n.is_empty() && *n != "default")
    {
        let meta: serde_json::Value = config_json(&context_file(config, name))
            .context("The selected Docker context is unavailable")?;
        ensure!(
            meta["Name"].as_str() == Some(name),
            "Docker context name has changed"
        );
        let host = meta
            .pointer("/Endpoints/docker/Host")
            .and_then(|v| v.as_str())
            .context("The selected Docker context has no engine endpoint")?;
        return Ok((local_host(host)?, crate::inspection::clean(name, 96)));
    }
    let default = PathBuf::from("/var/run/docker.sock");
    if selected.as_deref() == Some("default") || default.try_exists()? {
        return Ok((default, "default".into()));
    }
    let known = [
        ("Docker Desktop", ".docker/run/docker.sock"),
        ("OrbStack", ".orbstack/run/docker.sock"),
        ("Colima", ".colima/default/docker.sock"),
        ("Rancher Desktop", ".rd/docker.sock"),
    ];
    let mut found = known
        .into_iter()
        .map(|(name, path)| (home.join(path), name.to_owned()))
        .filter(|(p, _)| p.exists());
    let socket = found
        .next()
        .context("Start a local Docker-compatible engine, then refresh its inventory")?;
    ensure!(
        found.next().is_none(),
        "Multiple local engines found. Select a Docker context, then refresh"
    );
    Ok(socket)
}

pub fn inspect(cancel: &AtomicBool) -> Result<Usage> {
    let home = dirs::home_dir().context("Home folder is unavailable")?;
    let config = std::env::var_os("DOCKER_CONFIG")
        .filter(|p| !p.is_empty())
        .map_or_else(|| home.join(".docker"), PathBuf::from);
    let (path, source) = socket_location(
        &home,
        &config,
        std::env::var("DOCKER_CONTEXT").ok().as_deref(),
        std::env::var("DOCKER_HOST").ok().as_deref(),
    )?;
    // Docker Desktop and other runtimes may expose an alias in /var/run.
    let path = fs::canonicalize(path)
        .context("Start the selected local engine, then refresh its inventory")?;
    let stat = crate::platform::check_chain(&path)?;
    ensure!(
        stat.file_type().is_socket() && stat.uid() == unsafe { libc::geteuid() },
        "Docker inspection requires a local socket owned by the current user"
    );
    let mut usage = query(&path, cancel)?;
    usage.source = source;
    Ok(usage)
}

fn query(path: &Path, cancel: &AtomicBool) -> Result<Usage> {
    ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
    tokio::runtime::Builder::new_current_thread()
        .enable_io()
        .enable_time()
        .build()?
        .block_on(async {
            tokio::select! {
                biased;
                () = async {
                    while !cancel.load(Ordering::Relaxed) {
                        tokio::time::sleep(Duration::from_millis(25)).await;
                    }
                } => anyhow::bail!("Cancelled"),
                result = read_usage(path) => result,
            }
        })
}

async fn read_usage(path: &Path) -> Result<Usage> {
    let client = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .unix_socket(path.to_owned())
        .timeout(Duration::from_secs(6))
        .build()?;
    let mut response = client
        .get("http://localhost/v1.44/system/df")
        .send()
        .await
        .context("Could not read storage from the selected Docker engine")?;
    ensure!(
        response.status().is_success(),
        "Docker disk usage returned HTTP {}",
        response.status().as_u16()
    );
    const LIMIT: usize = 4 << 20;
    ensure!(
        response
            .content_length()
            .is_none_or(|bytes| bytes <= LIMIT as u64),
        "Docker disk-usage response exceeded 4 MiB"
    );
    let mut data = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        ensure!(
            chunk.len() <= LIMIT - data.len(),
            "Docker disk-usage response exceeded 4 MiB"
        );
        data.extend_from_slice(&chunk);
    }
    parse(&data)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disk_usage_separates_guest_shared_layers_and_unknown_volume_bytes() {
        let report = parse(
            br#"{
            "LayersSize": 240,
            "Images":[{"Id":"fixture","RepoTags":["sample:latest"],"Size":220,"SharedSize":180}],
            "Containers":[{"Id":"fixture","SizeRw":12}],
            "Volumes":[{"Name":"fixture","UsageData":{"Size":-1}}],
            "BuildCache":[{"ID":"fixture","Size":50,"Shared":true}]
        }"#,
        )
        .unwrap();
        assert_eq!(report.layers, Some(240));
        assert_eq!(report.rows.each_ref().map(Vec::len), [1, 1, 1, 1]);
        assert_eq!(report.rows[0][0].shared, Some(180));
        assert_eq!(report.rows[2][0].bytes, None);
        assert!(parse(br#"{"unexpected":true}"#).is_err());
    }

    #[test]
    fn resolves_contexts_from_each_users_configuration_and_rejects_remote_engines() {
        let temp = tempfile::tempdir().unwrap();
        for user in ["Sam", "Zoë Work"] {
            let home = temp.path().canonicalize().unwrap().join(user);
            let config = home.join("Custom Docker config");
            let socket = home.join(".colima/team/docker.sock");
            let host = format!("unix://{}", socket.display());
            let file = context_file(&config, "team");
            fs::create_dir_all(file.parent().unwrap()).unwrap();
            fs::write(
                config.join("config.json"),
                br#"{"currentContext":"team","auths":{}}"#,
            )
            .unwrap();
            fs::write(
                &file,
                serde_json::json!({"Name":"team","Endpoints":{"docker":{"Host":host}}}).to_string(),
            )
            .unwrap();
            assert_eq!(
                socket_location(&home, &config, None, None).unwrap(),
                (socket.clone(), "team".into())
            );
            assert_eq!(
                socket_location(&home, &config, Some("team"), Some("tcp://remote"))
                    .unwrap()
                    .0,
                socket
            );
            assert!(socket_location(&home, &config, None, Some("ssh://remote")).is_err());
            fs::write(
                &file,
                br#"{"Name":"team","Endpoints":{"docker":{"Host":"tcp://remote"}}}"#,
            )
            .unwrap();
            assert!(socket_location(&home, &config, None, None).is_err());
            assert!(socket_location(&home, &config, Some("missing"), None).is_err());
            assert!(local_host("unix://relative/docker.sock").is_err());
        }
    }

    #[test]
    fn all_reported_resources_remain_browsable_even_when_many_images_are_larger() {
        let images: Vec<_> = (0..100).map(|i| serde_json::json!({
            "Id":format!("id-{i}"), "RepoTags":["<none>:<none>"], "RepoDigests":[format!("repo@sha256:{i}")], "Size":100+i
        })).collect();
        let data = serde_json::json!({"Images":images, "Containers":[{"Id":"c","Names":["/worker"],"Image":"job:v2","State":"exited","SizeRw":0}],
            "Volumes":[{"Name":"small","UsageData":{"RefCount":0,"Size":null}}], "BuildCache":[{"ID":"cache","InUse":true,"Type":"regular","Size":1}]});
        let usage = parse(&serde_json::to_vec(&data).unwrap()).unwrap();
        assert_eq!(usage.rows.each_ref().map(Vec::len), [100, 1, 1, 1]);
        assert_eq!(usage.rows[0][0].name, "repo@sha256:99");
        assert_eq!(usage.rows[1][0].name, "worker");
        assert_eq!(usage.rows[1][0].detail, "job:v2 · exited");
        assert_eq!(usage.rows[1][0].bytes, Some(0));
        assert_eq!(usage.rows[2][0].bytes, None);
        assert!(usage.rows[3][0].detail.contains("in use"));
    }

    #[test]
    #[ignore = "requires the isolated runner's disposable Unix socket"]
    fn docker_socket_request_and_stalled_cancellation() {
        let socket =
            std::path::PathBuf::from(std::env::var_os("OPEN_GDU_TEST_DOCKER_SOCKET").unwrap());
        let cancel = AtomicBool::new(false);
        let usage = query(&socket, &cancel).unwrap();
        assert_eq!(usage.layers, Some(256));
        assert_eq!(usage.rows.each_ref().map(Vec::len), [1, 0, 0, 0]);

        let started = std::time::Instant::now();
        std::thread::scope(|threads| {
            threads.spawn(|| {
                std::thread::sleep(Duration::from_millis(300));
                cancel.store(true, Ordering::Relaxed);
            });
            assert_eq!(
                query(&socket, &cancel).unwrap_err().to_string(),
                "Cancelled"
            );
        });
        assert!(started.elapsed() < Duration::from_secs(3));
    }
}
