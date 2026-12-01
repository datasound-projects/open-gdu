use anyhow::{Result, ensure};
use open_gdu::{
    duplicates,
    gdu::Scan,
    model::{CATEGORIES, Id, Settings, date, size},
    platform,
};
use serde_json::{Value, json};
use std::{io::Read, path::Path, sync::Arc};

pub const MAX_ITEMS: usize = 12;
pub const MAX_EXCERPT: usize = 8192;

#[derive(Clone)]
pub struct Selection {
    pub scan: Arc<Scan>,
    pub items: Vec<Id>,
    pub duplicates: Vec<Option<usize>>,
}

pub fn protected(path: &Path, settings: &Settings) -> bool {
    platform::protected(path)
        || platform::cloud_location(path)
        || settings
            .protected
            .iter()
            .chain(&settings.exclusions)
            .any(|root| platform::protection_contains(root, path))
        || path.components().any(|part| {
            let part = part.as_os_str().to_string_lossy().to_ascii_lowercase();
            part == ".env"
                || part.starts_with("sk-")
                || part.starts_with("akia")
                || part.starts_with(".env.")
                || part.starts_with(".")
                || [
                    "credentials",
                    "secrets",
                    "password",
                    "private_key",
                    "api_key",
                    "token",
                    "id_rsa",
                    "id_ed25519",
                    "keychain",
                    "github_pat_",
                    "ghp_",
                    "xoxb-",
                ]
                .iter()
                .any(|s| part.contains(s))
                || [
                    "pem",
                    "key",
                    "p12",
                    "pfx",
                    "kdbx",
                    "jks",
                    "mobileprovision",
                    "sqlite",
                    "db",
                ]
                .iter()
                .any(|ext| part.ends_with(&format!(".{ext}")))
        })
}

pub fn category_name(id: u16) -> &'static str {
    CATEGORIES
        .get(id as usize)
        .copied()
        .unwrap_or("Custom category")
}

pub fn summary(scan: &Scan) -> Value {
    let summary = &scan.index.summary;
    let largest = |ids: &[Id]| {
        ids.iter()
            .take(8)
            .map(|&id| {
                let node = scan.index.get(id);
                json!({"category": category_name(scan.index.get(id).category), "allocated_bytes": node.a.allocated,
            "modification_date_utc": date(node.a.mtime)})
            })
            .collect::<Vec<_>>()
    };
    json!({
        "source": if scan.restored { "Saved GDU scan from a previous session" } else { "Completed GDU scan from this session" },
        "scope": if scan.entire_system { "eligible local volumes" } else { "selected locations" },
        "scan_finished_unix_seconds": scan.started_at.checked_add(scan.duration).and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|t| t.as_secs()),
        "entries_with_uncertain_coverage": summary.uncertain_entries,
        "capacity_at_scan_by_root": scan.capacity.iter().enumerate().map(|(i, v)| v.as_ref().map(|v| json!({"root_number":i+1, "available_bytes":v.available,"volume_capacity_bytes":v.total}))).collect::<Vec<_>>(),
        "allocation_mode": if scan.settings.exclusive { "exclusive allocated blocks" } else { "allocated blocks" },
        "scan_started_unix_seconds": scan.started_at.duration_since(std::time::UNIX_EPOCH).ok().map(|t| t.as_secs()),
        "scan_duration_seconds": scan.duration.as_secs(),
        "skipped_mount_count": scan.skipped_mounts.len(),
        "volumes_or_folders": scan.roots.len(),
        "allocated_bytes": summary.allocated,
        "apparent_bytes": summary.apparent,
        "shared_bytes_reported": summary.reported_shared,
        "file_count": summary.files,
        "folder_count": summary.folders,
        "inaccessible_directory_count": summary.errors.len(),
        "scan_warning_count": scan.warnings.len(),
        "bytes_in_files_modified_over_one_year_ago": summary.older,
        "native_cleanup_match_count": scan.index.matches.len(),
        "category_bytes": summary.categories.iter().take(64).map(|&(id, bytes)| {
            json!({"category": CATEGORIES.get(id as usize).copied().unwrap_or("Custom category"), "allocated_bytes": bytes})
        }).collect::<Vec<_>>(),
        "largest_files_without_names": largest(&summary.top_files),
        "largest_folders_without_names": largest(&summary.top_folders),
    })
}

impl Selection {
    pub fn can_share_text(&self, settings: &Settings) -> bool {
        self.items.len() == 1 && {
            let path = self.scan.index.path(self.items[0]);
            !protected(&path, settings) && !protected(&path, &self.scan.settings)
        }
    }

    pub fn metadata(&self, show_names: bool, show_paths: bool, settings: &Settings) -> Value {
        let index = &self.scan.index;
        Value::Array(self.items.iter().enumerate().map(|(i, &id)| {
            let path = index.path(id);
            let node = index.get(id);
            let can_identify = !node.unsafe_name && !node.a.notreg
                && !protected(&path, settings) && !protected(&path, &self.scan.settings);
            let mut facts = json!({
                "item": format!("item:{}", i + 1),
                "kind": if node.folder { "folder" } else { "file" },
                "allocated_bytes": node.a.allocated,
                "apparent_bytes": node.a.apparent,
                "shared_bytes_reported": node.a.shared,
                "modification_date_utc": date(node.a.mtime),
                "storage_category": category_name(node.category),
                "storage_category_basis": node.rule.label(),
                "indexed_item_count": node.a.items,
                "access_error": node.a.read_error,
                "non_regular_entry": node.a.notreg,
                "hard_link": node.a.hlnkc,
                "verified_duplicate_group_copies": self.duplicates.get(i).copied().flatten(),
            });
            if show_names && can_identify {
                facts["name"] = redact(&index.label(id).chars().take(200).collect::<String>()).into();
            }
            if show_paths && can_identify
                && let Some(path) = path.to_str().filter(|p| p.len() <= 1024) {
                    facts["path"] = redact(path).into();
                }
            if let Some(m) = node.cleanup.map(|i| &index.matches[i as usize]) {
                facts["gdu_cleanup"] = json!({"category": m.category, "confidence": m.confidence,
                    "inherited": path != m.path});
                if show_paths && can_identify {
                    facts["gdu_cleanup"]["hint"] = redact(&m.hint.chars().take(260).collect::<String>()).into();
                }
            }
            facts
        }).collect())
    }

    pub fn preview(&self, settings: &Settings) -> Result<String> {
        ensure!(
            self.items.len() == 1,
            "Select one text file to preview an excerpt."
        );
        let id = self.items[0];
        let index = &self.scan.index;
        let node = index.get(id);
        let path = index.path(id);
        ensure!(
            !node.folder
                && !node.a.notreg
                && !node.a.hlnkc
                && !node.unsafe_name
                && !node.a.read_error,
            "Choose a regular, accessible file."
        );
        ensure!(
            self.can_share_text(settings),
            "This location is protected from content sharing."
        );
        let ext = path
            .extension()
            .and_then(|v| v.to_str())
            .unwrap_or_default()
            .to_ascii_lowercase();
        ensure!(
            matches!(
                ext.as_str(),
                "txt"
                    | "md"
                    | "rst"
                    | "csv"
                    | "tsv"
                    | "rs"
                    | "go"
                    | "py"
                    | "js"
                    | "ts"
                    | "java"
                    | "c"
                    | "h"
                    | "cpp"
                    | "swift"
                    | "html"
                    | "css"
                    | "sh"
                    | "json"
                    | "toml"
                    | "yaml"
                    | "yml"
            ),
            "Excerpt preview supports common UTF-8 text, configuration and source files."
        );
        let fingerprint = platform::capture(&path)?;
        ensure!(
            fingerprint.links == 1 && duplicates::matches_scan(index, id, &fingerprint),
            "Rescan this file before previewing its contents."
        );
        let mut handle = platform::open_checked(&path, &fingerprint)?;
        let mut bytes = Vec::new();
        handle
            .by_ref()
            .take((MAX_EXCERPT + 1) as u64)
            .read_to_end(&mut bytes)?;
        ensure!(
            platform::current(&handle)? == fingerprint && platform::capture(&path)? == fingerprint,
            "File changed while previewing."
        );
        let truncated = bytes.len() > MAX_EXCERPT;
        bytes.truncate(MAX_EXCERPT);
        let utf8 = match std::str::from_utf8(&bytes) {
            Ok(text) => text,
            Err(error) if truncated && error.error_len().is_none() => {
                std::str::from_utf8(&bytes[..error.valid_up_to()])?
            }
            Err(error) => return Err(error.into()),
        };
        ensure!(
            !utf8
                .chars()
                .any(|c| c.is_control() && !matches!(c, '\t' | '\r' | '\n')),
            "This file is not supported UTF-8 text."
        );
        Ok(redact(utf8))
    }

    pub fn labels(&self) -> impl Iterator<Item = (Id, String)> + '_ {
        self.items.iter().enumerate().map(|(i, &id)| {
            (
                id,
                format!(
                    "item:{} · {} · {}",
                    i + 1,
                    self.scan.index.label(id),
                    size(self.scan.index.get(id).a.allocated)
                ),
            )
        })
    }
}

pub fn redact(text: &str) -> String {
    let mut key_block = false;
    text.lines()
        .map(|line| {
            if line.contains("-----BEGIN ") && line.contains("PRIVATE KEY") {
                key_block = true;
            }
            if key_block {
                if line.contains("-----END ") {
                    key_block = false;
                }
                return "[private key redacted]";
            }
            let lower = line.to_ascii_lowercase();
            let assignment = lower.contains('=') || lower.contains(':');
            let normalized = lower.replace(['-', '_', ' '], "");
            let cookie_header = lower
                .split_once(':')
                .is_some_and(|(name, _)| matches!(name.trim(), "cookie" | "set-cookie"));
            let mut words = lower.split_whitespace();
            let bearer_value = words.any(|word| word == "bearer") && words.next().is_some();
            let assignment_secret = assignment
                && [
                    "password",
                    "passwd",
                    "apikey",
                    "accesstoken",
                    "refreshtoken",
                    "sessiontoken",
                    "secret",
                    "privatekey",
                    "authtoken",
                    "npmauthtoken",
                    "authorization",
                ]
                .iter()
                .any(|value| normalized.contains(value));
            let url_credentials = lower.split("://").skip(1).any(|url| {
                url.split(['/', '?', '#', ' '])
                    .next()
                    .and_then(|authority| authority.rsplit_once('@'))
                    .is_some_and(|(credentials, _)| credentials.contains(':'))
            });
            let jwt = line
                .split(|c: char| !(c.is_ascii_alphanumeric() || ".-_".contains(c)))
                .any(|part| {
                    part.starts_with("eyJ")
                        && part.split('.').filter(|part| part.len() >= 8).count() == 3
                });
            let old_api_key = lower
                .split(|c: char| !(c.is_ascii_alphanumeric() || "-_".contains(c)))
                .any(|part| part.starts_with("sk-") && part.len() >= 20);
            if assignment_secret
                || cookie_header
                || bearer_value
                || url_credentials
                || jwt
                || old_api_key
                || [
                    "sk-proj-",
                    "sk-live-",
                    "sk-ant-",
                    "ghp_",
                    "gho_",
                    "ghs_",
                    "ghr_",
                    "ghu_",
                    "github_pat_",
                    "xoxb-",
                    "xoxp-",
                    "glpat-",
                    "akia",
                    "bearer ",
                ]
                .iter()
                .any(|value| lower.contains(value))
            {
                "[possible credential redacted]"
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_credentials_in_prose_and_preserves_ordinary_storage_terms() {
        let text = "Check disk-usage results\nclient-secret: synthetic-fixture\npostgres://fixture:synthetic@example.invalid/db\nJWT eyJmaXh0dXJl.eyJwYXlsb2Fk.c2lnbmF0dXJl\nCI secret is ghs_fixtureonly";
        let output = redact(text);
        assert!(output.starts_with("Check disk-usage results\n"));
        assert_eq!(output.matches("[possible credential redacted]").count(), 4);
    }

    #[test]
    fn redacts_pasted_cookie_headers_and_tab_separated_credentials() {
        let output = redact(
            "  Cookie: session=fixture\nSet-Cookie: id=fixture\nBearer\tfixture\nCookie storage usage\nBearer",
        );
        assert_eq!(output.matches("[possible credential redacted]").count(), 3);
        assert!(output.ends_with("Cookie storage usage\nBearer"));
        assert!(!output.contains("fixture"));
    }

    #[test]
    fn contexts_block_sensitive_paths_and_redact_known_secret_patterns() {
        assert!(protected(
            Path::new("/workspace/.env.local"),
            &Settings::default()
        ));
        assert!(protected(
            Path::new("/workspace/signing.p12"),
            &Settings::default()
        ));
        assert!(!protected(
            Path::new("/workspace/notes.txt"),
            &Settings::default()
        ));
        let content = redact(
            "project notes\napi_key=fixture\n-----BEGIN PRIVATE KEY-----\nencoded fixture\n-----END PRIVATE KEY-----\nfinal note",
        );
        assert!(content.starts_with("project notes"));
        assert!(content.ends_with("final note"));
        assert!(!content.contains("fixture"));
    }
}
