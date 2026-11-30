use super::{
    Budget, Confidence, Coverage, CoverageState, FileObservation, Finding, Indexed, Mode, Report,
    Rule, Severity, Signature, checkpoint, macos,
};
use crate::{inspection, model, platform};
use anyhow::{Result, ensure};
use core_foundation::url::CFURL;
use ring::digest::{self, SHA256};
use security_framework::os::macos::code_signing::{Flags, SecRequirement, SecStaticCode};
use std::{
    collections::HashSet,
    fs::File,
    io::{Read, Write},
    os::{fd::AsRawFd, unix::fs::MetadataExt},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    time::{Duration, Instant},
};

const MAX_SIGNATURES: usize = 48;
const MAX_SCAN_TIME: Duration = Duration::from_secs(25);
const ZIP_LIMIT: u64 = 8 << 20;
const EICAR: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";
const TEST_SOURCE: &str = "https://www.eicar.org/download-anti-malware-testfile/";
const MICROSOFT: &str = "https://www.microsoft.com/en-us/security/blog/2026/05/06/clickfix-campaign-uses-fake-macos-utilities-lures-deliver-infostealers/";
const SENTINEL: &str =
    "https://www.sentinelone.com/labs/resourceful-macos-malware-hides-in-named-fork/";

// Exact file digests published by the original researchers. No sample bytes,
// rule downloads, family guessing, or network reputation calls.
pub(super) const INDICATORS: &[(&str, &str, &str)] = &[
    (
        "9d2da07aa6e7db3fbc36b36f0cfd74f78d5815f5ba55d0f0405cdd668bd13767",
        "Microsoft macOS payload indicator",
        MICROSOFT,
    ),
    (
        "7ca42f1f23dbdc9427c9f135815bb74708a7494ea78df1fbc0fc348ba2a161ae",
        "Microsoft macOS payload indicator",
        MICROSOFT,
    ),
    (
        "241a50befcf5c1aa6dab79664e2ba9cb373cc351cb9de9c3699fd2ecb2afab05",
        "Microsoft macOS payload indicator",
        MICROSOFT,
    ),
    (
        "522fdfaff44797b9180f36c654f77baf5cdeaab861bbf372ccfc1a5bd920d62e",
        "Microsoft macOS payload indicator",
        MICROSOFT,
    ),
    (
        "5673ace10a07905503486f5f4eeb8d45a4d56a2168b0274084750f68eb7a1362",
        "Bundlore disk-image indicator",
        SENTINEL,
    ),
    (
        "43b9157a4ad42da1692cfb5b571598fcde775c7d1f9c7d56e6d6c13da5b35537",
        "Bundlore executable indicator",
        SENTINEL,
    ),
];

fn digest_hex(digest: digest::Digest) -> String {
    use std::fmt::Write as _;
    let mut hex = String::with_capacity(64);
    for byte in digest.as_ref() {
        let _ = write!(hex, "{byte:02x}");
    }
    hex
}

fn matching_digest(hash: &str, path: &Path, member: Option<&str>) -> Option<Finding> {
    let (rule, severity, title, source) = if hash == EICAR {
        (
            Rule::TestFile,
            Severity::Informational,
            "EICAR scanner test file",
            TEST_SOURCE,
        )
    } else {
        let &(_, label, source) = INDICATORS.iter().find(|(known, _, _)| *known == hash)?;
        (Rule::PublishedDigest, Severity::Confirmed, label, source)
    };
    let target = member.map_or_else(
        || path.display().to_string(),
        |name| format!("{} · ZIP member {name}", path.display()),
    );
    Some(Finding {
        rule,
        severity,
        confidence: Confidence::High,
        title,
        evidence: format!("{target} · SHA-256 {hash}"),
        observed: model::now(),
        path: Some(path.to_owned()),
        pid: None,
        source: Some(source),
    })
}

fn file_interest(name: &str, len: u64, mode: Mode) -> bool {
    // The exact EICAR file is 68 bytes regardless of its filename.
    if len == 68 {
        return true;
    }
    let ext = name.rsplit_once('.').map_or("", |(_, ext)| ext);
    [
        "command",
        "sh",
        "bash",
        "zsh",
        "scpt",
        "applescript",
        "pkg",
        "dmg",
        "zip",
        "dylib",
        "bundle",
        "so",
        "com",
        "bin",
        "exe",
    ]
    .iter()
    .any(|known| ext.eq_ignore_ascii_case(known))
        || (mode == Mode::Deep
            && (ext.is_empty()
                || [
                    "py", "js", "rb", "pl", "crx", "xpi", "tar", "gz", "7z", "rar",
                ]
                .iter()
                .any(|known| ext.eq_ignore_ascii_case(known))))
}

fn sensitive(path: &Path) -> bool {
    platform::cloud_location(path)
        || path.iter().any(|component| {
            let name = component.to_string_lossy().to_ascii_lowercase();
            matches!(
                name.as_str(),
                "keychains"
                    | ".ssh"
                    | ".gnupg"
                    | ".aws"
                    | ".kube"
                    | ".password-store"
                    | ".env"
                    | "credentials"
                    | "mobile documents"
                    | "messages"
                    | "mail"
                    | "cookies"
                    | "login data"
                    | "secrets"
            ) || name.starts_with(".env.")
                || [".key", ".pem", ".p12", ".pfx", ".keychain", ".keychain-db"]
                    .iter()
                    .any(|ext| name.ends_with(ext))
        })
}

fn eligible(path: &Path, indexed: Option<&Indexed>) -> bool {
    path.is_absolute()
        && path.to_str().is_some()
        && !sensitive(path)
        && !indexed.is_some_and(|i| {
            i.exclusions
                .iter()
                .any(|root| platform::location_contains(root, path))
        })
}

struct Candidate {
    path: PathBuf,
    recorded: Option<(u64, Option<i64>)>,
}

fn candidates(
    report: &Report,
    indexed: Option<&Indexed>,
    max: usize,
    cancel: &AtomicBool,
) -> Result<(Vec<Candidate>, bool)> {
    let mut candidates = Vec::new();
    let mut seen = HashSet::new();
    let mut capped = false;
    let mut add = |path: PathBuf, recorded, limit| {
        if eligible(&path, indexed) && !seen.contains(&path) {
            if candidates.len() == limit {
                capped = true;
                return false;
            }
            seen.insert(path.clone());
            candidates.push(Candidate { path, recorded });
        }
        true
    };
    // Preserve a share of the budget for startup and running executable paths.
    // Prefer the user's indexed scope before hashing other visible programs.
    if let Some(source) = indexed {
        let index = &source.index;
        let deadline = Instant::now() + Duration::from_secs(2);
        let indexed_limit = max - max / 4;
        for (id, item) in index.nodes.iter().enumerate() {
            if id % 1024 == 0 {
                checkpoint(cancel)?;
                if Instant::now() >= deadline {
                    return Ok((candidates, true));
                }
            }
            if !item.folder
                && !item.unsafe_name
                && !item.a.notreg
                && (file_interest(&item.a.name, item.a.apparent, report.mode)
                    || item.parent.is_some_and(|p| {
                        let parent = index.get(p);
                        parent.a.name == "MacOS"
                            && parent
                                .parent
                                .is_some_and(|id| index.get(id).a.name == "Contents")
                    }))
                && !add(
                    index.path(id as model::Id),
                    Some((item.a.apparent, item.a.mtime)),
                    indexed_limit,
                )
            {
                break;
            }
        }
    }
    for path in report
        .startup
        .iter()
        .filter_map(|s| s.program.as_ref())
        .chain(report.processes.iter().filter_map(|p| p.path.as_ref()))
    {
        checkpoint(cancel)?;
        if !(path.starts_with("/System")
            || path.starts_with("/usr/libexec")
            || path.starts_with("/usr/sbin")
            || path.starts_with("/sbin"))
            && !add(path.clone(), None, max)
        {
            break;
        }
    }
    Ok((candidates, capped))
}

fn provenance(file: &File) -> Option<bool> {
    let name = c"com.apple.quarantine";
    // Ask for presence only. The value can contain identifiers and provenance
    // URLs and is not necessary for the observation.
    let size = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            name.as_ptr(),
            std::ptr::null_mut(),
            0,
            0,
            0,
        )
    };
    if size >= 0 {
        Some(true)
    } else if std::io::Error::last_os_error().raw_os_error() == Some(libc::ENOATTR) {
        Some(false)
    } else {
        None
    }
}

fn format(prefix: &[u8]) -> &'static str {
    match prefix.get(..4) {
        Some(
            [0xfe, 0xed, 0xfa, 0xce | 0xcf]
            | [0xce | 0xcf, 0xfa, 0xed, 0xfe]
            | [0xca, 0xfe, 0xba, 0xbe | 0xbf]
            | [0xbe | 0xbf, 0xba, 0xfe, 0xca],
        ) => "Mach-O signature",
        Some([b'P', b'K', 3, 4] | [b'P', b'K', 5, 6]) => "ZIP",
        Some([b'x', b'a', b'r', b'!']) => "XAR package",
        _ if prefix.starts_with(b"#!") => "Script header",
        _ if prefix.starts_with(b"MZ") => "PE signature",
        _ => "File bytes",
    }
}

fn signing_error(code: i32) -> Signature {
    match code {
        -67062 => Signature::Unsigned,
        -67061 => Signature::Invalid,
        _ => Signature::Unavailable(code),
    }
}

fn signature(path: &Path) -> Signature {
    let Some(url) = CFURL::from_path(path, false) else {
        return Signature::Unavailable(0);
    };
    let code = match SecStaticCode::from_path(&url, Flags::NONE) {
        Ok(code) => code,
        Err(error) => return signing_error(error.code()),
    };
    let flags = Flags::CHECK_ALL_ARCHITECTURES
        | Flags::DO_NOT_VALIDATE_RESOURCES
        | Flags::NO_NETWORK_ACCESS
        | Flags::RESTRICT_SYMLINKS;
    let Ok(any) = "always".parse::<SecRequirement>() else {
        return Signature::Unavailable(0);
    };
    if let Err(error) = code.check_validity(flags, &any) {
        return signing_error(error.code());
    }
    if "anchor apple"
        .parse::<SecRequirement>()
        .is_ok_and(|req| code.check_validity(flags, &req).is_ok())
    {
        Signature::AppleSigned
    } else {
        Signature::SignedIntegrityVerified
    }
}

struct CheckedFile {
    observation: FileObservation,
    findings: Vec<Finding>,
    incomplete_archive: bool,
}

fn inspect(
    candidate: Candidate,
    remaining: &mut u64,
    max_file: u64,
    sign: bool,
    deadline: Instant,
    cancel: &AtomicBool,
) -> Result<CheckedFile> {
    let path = candidate.path;
    checkpoint(cancel)?;
    let (meta_handle, meta) = platform::open_metadata(&path)?;
    macos::local(&meta_handle)?;
    let identity = platform::live_fingerprint(&meta);
    let modified = platform::unix_seconds(meta.modified().ok());
    ensure!(
        meta.is_file() && identity.len <= (*remaining).min(max_file),
        "File exceeds the scan budget"
    );
    if let Some((size, date)) = candidate.recorded {
        ensure!(
            identity.len == size && (date.is_none() || modified == date),
            "File changed since GDU indexing"
        );
    }
    let mut file = platform::open_checked(&path, &identity)?;
    macos::local(&file)?;
    let download_provenance = provenance(&file);
    let mut hasher = digest::Context::new(&SHA256);
    let mut chunk = [0_u8; 32 << 10];
    let mut left = identity.len;
    let mut file_format = "File bytes";
    let mut zip = None::<Vec<u8>>;
    while left != 0 {
        checkpoint(cancel)?;
        ensure!(Instant::now() < deadline, "File scan time budget reached");
        let remaining_chunk = left.min(chunk.len() as u64) as usize;
        let read = file.read(&mut chunk[..remaining_chunk])?;
        *remaining = remaining.saturating_sub(read as u64);
        ensure!(read > 0, "File became shorter during verification");
        let bytes = &chunk[..read];
        if left == identity.len {
            file_format = format(bytes);
            if file_format == "ZIP" && identity.len <= ZIP_LIMIT {
                zip = Some(Vec::with_capacity(identity.len as usize));
            }
        }
        if let Some(zip) = &mut zip {
            zip.write_all(bytes)?;
        }
        hasher.update(bytes);
        left -= read as u64;
    }
    verify(&path, &file, &identity)?;
    let digest = digest_hex(hasher.finish());
    let mut findings = matching_digest(&digest, &path, None)
        .into_iter()
        .collect::<Vec<_>>();
    let mut incomplete_archive = false;
    let archive = if file_format == "ZIP" {
        if let Some(zip) = zip {
            let mut archive_findings = Vec::new();
            match inspection::security_zip(&zip, cancel, |member, bytes| {
                if let Some(finding) = matching_digest(
                    &digest_hex(digest::digest(&SHA256, bytes)),
                    &path,
                    Some(member),
                ) {
                    archive_findings.push(finding);
                }
            }) {
                Ok((checked, skipped, complete)) => {
                    findings.extend(archive_findings);
                    incomplete_archive = skipped != 0 || !complete;
                    Some(format!(
                        "{checked} ZIP members hashed · {skipped} skipped.{}",
                        if complete {
                            ""
                        } else {
                            " Inspection limit reached."
                        }
                    ))
                }
                Err(_) => {
                    incomplete_archive = true;
                    Some("ZIP members unavailable or malformed. Container digest checked.".into())
                }
            }
        } else {
            incomplete_archive = true;
            Some("ZIP exceeds the member-inspection size limit.".into())
        }
    } else if file_format == "XAR package"
        || path.extension().is_some_and(|ext| {
            ext.eq_ignore_ascii_case("dmg")
                || ext.eq_ignore_ascii_case("gz")
                || ext.eq_ignore_ascii_case("rar")
                || ext.eq_ignore_ascii_case("7z")
                || ext.eq_ignore_ascii_case("tar")
        })
    {
        incomplete_archive = true;
        Some("Container digest checked. Members unavailable for this format.".into())
    } else {
        None
    };
    let signature = if sign && file_format == "Mach-O signature" {
        verify(&path, &file, &identity)?;
        let signature = signature(&path);
        verify(&path, &file, &identity)?;
        if signature == Signature::Invalid {
            findings.push(Finding {
                rule: Rule::InvalidSignature,
                severity: Severity::Review,
                confidence: Confidence::High,
                title: "Executable signature failed validation",
                evidence: format!(
                    "{} · Apple Security framework returned an invalid signature.",
                    path.display()
                ),
                observed: model::now(),
                path: Some(path.clone()),
                pid: None,
                source: None,
            });
        }
        Some(signature)
    } else {
        None
    };
    verify(&path, &file, &identity)?;
    Ok(CheckedFile {
        observation: FileObservation {
            path,
            format: file_format,
            bytes: identity.len,
            modified,
            owner_uid: meta.uid(),
            permissions: meta.mode() & 0o7777,
            sha256: Some(digest),
            download_provenance,
            signature,
            archive,
            identity,
        },
        findings,
        incomplete_archive,
    })
}

fn verify(path: &Path, file: &File, identity: &platform::Fingerprint) -> Result<()> {
    ensure!(
        platform::current(file)? == *identity && platform::capture(path)? == *identity,
        "File changed while security checks were running"
    );
    Ok(())
}

pub(super) fn scan(
    report: &mut Report,
    indexed: Option<&Indexed>,
    budget: Budget,
    cancel: &AtomicBool,
) -> Result<()> {
    let deadline = Instant::now() + MAX_SCAN_TIME;
    let (work, capped) = candidates(report, indexed, budget.max_files, cancel)?;
    let count = work.len();
    let mut checks = 0;
    let mut skipped_archives = 0;
    let mut failed = 0;
    let mut exhausted = false;
    let mut remaining = budget.max_bytes;
    for candidate in work {
        checkpoint(cancel)?;
        if Instant::now() >= deadline || remaining == 0 {
            exhausted = true;
            break;
        }
        let path = candidate.path.clone();
        let result = inspect(
            candidate,
            &mut remaining,
            budget.max_file_bytes,
            checks < MAX_SIGNATURES,
            deadline,
            cancel,
        );
        match result {
            Ok(checked) => {
                checks += usize::from(checked.observation.signature.is_some());
                skipped_archives += usize::from(checked.incomplete_archive);
                report.findings.extend(checked.findings);
                report.files.push(checked.observation);
            }
            Err(error) => {
                failed += 1;
                if report.file_issues.len() < 32 {
                    report
                        .file_issues
                        .push((path, inspection::clean(&error.to_string(), 230)));
                }
            }
        }
    }
    checkpoint(cancel)?;
    report.bytes_read = budget.max_bytes - remaining;
    report.files_skipped = count.saturating_sub(report.files.len());
    let limited = capped
        || exhausted
        || failed != 0
        || checks == MAX_SIGNATURES
        || skipped_archives != 0
        || indexed.is_none()
        || report.index_partial;
    report.coverage.push(Coverage {
        sensor: "Selected files and ZIP members",
        state: if limited { CoverageState::Limited } else { CoverageState::Observed },
        detail: format!(
            "{} files hashed · {} candidates skipped · {checks} signature checks · {skipped_archives} archives with limited member coverage.{}{}",
            report.files.len(), report.files_skipped,
            if capped || exhausted { " Candidate, time, or byte limits reached." } else { "" },
            if indexed.is_none() { " Run a GDU folder scan to include indexed files." } else { "" },
        ),
    });
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn exercise(path: PathBuf, recorded: Option<(u64, Option<i64>)>) -> Result<CheckedFile> {
        inspect(
            Candidate { path, recorded },
            &mut (2 << 20),
            1 << 20,
            false,
            Instant::now() + Duration::from_secs(2),
            &AtomicBool::new(false),
        )
    }

    #[test]
    fn stable_digest_detects_benign_test_file_and_refuses_links_and_stale_index() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let file = root.join("test.txt");
        let chunks = [
            b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$".as_slice(),
            b"EICAR-STANDARD-ANTIVIRUS-",
            b"TEST-FILE!$H+H*",
        ];
        fs::write(&file, chunks.concat()).unwrap();
        let report = exercise(file.clone(), None).unwrap();
        assert_eq!(report.observation.sha256.as_deref(), Some(EICAR));
        assert_eq!(report.findings[0].rule, Rule::TestFile);
        assert_eq!(report.findings[0].severity, Severity::Informational);
        assert!(
            !report.findings[0]
                .disclosure(1)
                .to_string()
                .contains("test.txt")
        );
        assert!(exercise(file.clone(), Some((100, None))).is_err());
        let alias = root.join("alias");
        std::os::unix::fs::symlink(file, &alias).unwrap();
        assert!(exercise(alias, None).is_err());
        assert!(sensitive(Path::new("/fixture/.ssh/private.key")));
    }

    #[test]
    fn published_indicators_are_distinct_and_never_return_sample_bytes() {
        let mut seen = HashSet::new();
        for &(hash, _, _) in INDICATORS {
            assert_eq!(hash.len(), 64);
            assert!(hash.bytes().all(|b| b.is_ascii_hexdigit()));
            assert!(seen.insert(hash));
            let evidence =
                matching_digest(hash, Path::new("/fixture/private-path.bin"), None).unwrap();
            assert_eq!(evidence.severity, Severity::Confirmed);
            let disclosed = evidence.disclosure(1).to_string();
            assert!(!disclosed.contains(hash) && !disclosed.contains("private-path"));
        }
    }

    #[test]
    fn verifies_a_native_apple_signature_without_running_the_executable() {
        assert_eq!(signature(Path::new("/bin/ls")), Signature::AppleSigned);
    }
}
