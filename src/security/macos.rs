use super::{
    Check, CheckState, Coverage, CoverageState, Endpoint, Process, Protocol, Report, Socket,
    StartupItem, checkpoint,
};
use crate::{inspection::clean, model, platform};
use anyhow::{Context, Result, ensure};
use plist::stream::{Event, Reader};
use std::{
    collections::HashMap,
    ffi::{CStr, CString, OsStr},
    fs::{File, OpenOptions},
    io::{self, BufWriter, Cursor, Read, Write},
    mem::MaybeUninit,
    net::IpAddr,
    os::{
        fd::{AsRawFd, FromRawFd, IntoRawFd},
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt},
        },
    },
    path::{Path, PathBuf},
    process::{Command, ExitStatus, Stdio},
    sync::atomic::AtomicBool,
    thread,
    time::{Duration, Instant},
};

const MAX_RECORDS: usize = 8_192;
const MAX_TOOL_BYTES: usize = 3 << 20;
const MAX_TOOL_TIME: Duration = Duration::from_secs(4);
const MAX_DIRECTORY_ITEMS: usize = 384;
const MAX_PLIST_BYTES: usize = 128 << 10;
const LOCAL_FS: &[&[u8]] = &[b"apfs", b"hfs", b"exfat", b"msdos", b"udf", b"cd9660"];

pub(super) fn local(file: &File) -> Result<()> {
    let mut stat = MaybeUninit::<libc::statfs>::uninit();
    // The descriptor identifies the opened object, including after a path change.
    if unsafe { libc::fstatfs(file.as_raw_fd(), stat.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    let stat = unsafe { stat.assume_init() };
    let kind = unsafe { CStr::from_ptr(stat.f_fstypename.as_ptr()) }.to_bytes();
    ensure!(
        stat.f_flags & libc::MNT_LOCAL as u32 != 0 && LOCAL_FS.contains(&kind),
        "Only supported local filesystems are inspected"
    );
    Ok(())
}

pub(crate) struct Output {
    pub(crate) status: ExitStatus,
    pub(crate) stdout: Vec<u8>,
    pub(crate) stderr: Vec<u8>,
}

fn nonblocking(file: &impl AsRawFd) -> io::Result<()> {
    let fd = file.as_raw_fd();
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn drain(src: &mut impl Read, bytes: &mut Vec<u8>) -> Result<bool> {
    let mut chunk = [0; 8192];
    loop {
        match src.read(&mut chunk) {
            Ok(0) => return Ok(true),
            Ok(count) => {
                ensure!(
                    bytes.len() + count <= MAX_TOOL_BYTES,
                    "System output exceeded the snapshot limit"
                );
                bytes.extend_from_slice(&chunk[..count]);
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e.into()),
        }
    }
}

// All callers provide fixed system binaries and arguments. No shell, inherited
// configuration, command lines, DNS lookups, or network payloads are needed.
pub(crate) fn run(program: &'static str, args: &[&str], cancel: &AtomicBool) -> Result<Output> {
    checkpoint(cancel)?;
    let mut child = Command::new(program)
        .args(args)
        .env_clear()
        .env("LC_ALL", "C")
        .env("TZ", "UTC")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .with_context(|| format!("Could not start {program}"))?;
    let result = (|| {
        let mut stdout = child.stdout.take().context("Missing output pipe")?;
        let mut stderr = child.stderr.take().context("Missing error pipe")?;
        nonblocking(&stdout)?;
        nonblocking(&stderr)?;
        let deadline = Instant::now() + MAX_TOOL_TIME;
        let mut output = Vec::new();
        let mut errors = Vec::new();
        loop {
            checkpoint(cancel)?;
            ensure!(Instant::now() < deadline, "The macOS query timed out");
            let out_done = drain(&mut stdout, &mut output)?;
            let err_done = drain(&mut stderr, &mut errors)?;
            if let Some(status) = child.try_wait()?
                && out_done
                && err_done
            {
                return Ok(Output {
                    status,
                    stdout: output,
                    stderr: errors,
                });
            }
            thread::sleep(Duration::from_millis(10));
        }
    })();
    if result.is_err() {
        let _ = child.kill();
        let _ = child.wait();
    }
    result
}

fn process_path(pid: u32) -> Option<PathBuf> {
    let pid = i32::try_from(pid).ok()?;
    let mut path = [0_u8; 4096];
    // proc_pidpath returns zero if the process exited or is not visible.
    let len = unsafe { libc::proc_pidpath(pid, path.as_mut_ptr().cast(), path.len() as u32) };
    if len <= 0 || len as usize >= path.len() {
        return None;
    }
    let nul = path.iter().position(|&b| b == 0).unwrap_or(len as usize);
    let path = PathBuf::from(OsStr::from_bytes(&path[..nul]));
    path.is_absolute().then_some(path)
}

fn process_bsd_info(pid: i32) -> Option<libc::proc_bsdinfo> {
    let mut bsd = MaybeUninit::<libc::proc_bsdinfo>::uninit();
    let size = size_of::<libc::proc_bsdinfo>() as i32;
    // Typed SDK buffers are only read when libproc writes the full structure.
    if unsafe {
        libc::proc_pidinfo(
            pid,
            libc::PROC_PIDTBSDINFO,
            0,
            bsd.as_mut_ptr().cast(),
            size,
        )
    } != size
    {
        return None;
    }
    let bsd = unsafe { bsd.assume_init() };
    (bsd.pbi_pid == pid as u32).then_some(bsd)
}

fn process_generation(bsd: &libc::proc_bsdinfo) -> (u64, u64, u32) {
    (bsd.pbi_start_tvsec, bsd.pbi_start_tvusec, bsd.pbi_uid)
}

fn process_info(pid: i32) -> Option<Process> {
    let bsd = process_bsd_info(pid)?;
    let mut usage = MaybeUninit::<libc::rusage_info_v2>::uninit();
    let usage =
        if unsafe { libc::proc_pid_rusage(pid, libc::RUSAGE_INFO_V2, usage.as_mut_ptr().cast()) }
            == 0
        {
            Some(unsafe { usage.assume_init() })
        } else {
            None
        };
    let path = process_path(bsd.pbi_pid);
    if process_generation(&bsd) != process_generation(&process_bsd_info(pid)?) {
        return None;
    }
    let fixed_name = bsd.pbi_name.map(|c| c as u8);
    let fixed_length = fixed_name
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(fixed_name.len());
    let fixed = String::from_utf8_lossy(&fixed_name[..fixed_length]);
    let name = path
        .as_ref()
        .and_then(|p| p.file_name())
        .and_then(OsStr::to_str)
        .filter(|s| !s.is_empty())
        .unwrap_or(if fixed.is_empty() {
            "Process name unavailable"
        } else {
            &fixed
        });
    Some(Process {
        pid: bsd.pbi_pid,
        parent: bsd.pbi_ppid,
        uid: bsd.pbi_uid,
        cpu_percent: None,
        resident_bytes: usage.as_ref().map(|u| u.ri_resident_size),
        started_unix: i64::try_from(bsd.pbi_start_tvsec).ok()?,
        start_micros: bsd.pbi_start_tvusec,
        cpu_nanos: usage
            .as_ref()
            .map(|u| u.ri_user_time.saturating_add(u.ri_system_time)),
        name: clean(name, 96),
        path,
    })
}

fn process_snapshot(cancel: &AtomicBool) -> Result<(Vec<Process>, usize, bool)> {
    let estimated = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    ensure!(estimated > 0, "macOS did not return a process inventory");
    let mut ids = vec![0_i32; (estimated as usize + 64).min(MAX_RECORDS)];
    let capacity = ids.len();
    let count = unsafe {
        libc::proc_listallpids(
            ids.as_mut_ptr().cast(),
            (capacity * size_of::<i32>()) as i32,
        )
    };
    ensure!(count > 0, "macOS did not return process identifiers");
    ids.truncate(count as usize);
    let mut skipped = 0;
    let mut rows = Vec::with_capacity(ids.len());
    for pid in ids.into_iter().filter(|&pid| pid > 0) {
        checkpoint(cancel)?;
        if let Some(row) = process_info(pid) {
            rows.push(row);
        } else {
            skipped += 1;
        }
    }
    rows.sort_unstable_by_key(|p| p.pid);
    Ok((rows, skipped, count as usize >= capacity))
}

fn endpoint(value: &str) -> Option<Endpoint> {
    let (host, port) = value.rsplit_once(':')?;
    let port = if port == "*" {
        None
    } else {
        Some(port.parse::<u16>().ok()?)
    };
    let host = if let Some(host) = host.strip_prefix('[') {
        host.strip_suffix(']')?
    } else {
        host
    };
    let (host, zone) = match host.split_once('%') {
        Some((host, zone))
            if !zone.is_empty()
                && zone.len() <= 24
                && zone.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') =>
        {
            (host, Some(zone.into()))
        }
        Some(_) => return None,
        None => (host, None),
    };
    let ip = if host == "*" {
        None
    } else {
        Some(host.parse::<IpAddr>().ok()?)
    };
    if zone.is_some() && !matches!(ip, Some(IpAddr::V6(_))) {
        return None;
    }
    Some(Endpoint { ip, zone, port })
}

#[derive(Default)]
struct PendingSocket<'a> {
    proto: Option<Protocol>,
    endpoints: Option<&'a str>,
    state: Option<String>,
}

fn parse_sockets(bytes: &[u8], time: i64) -> (Vec<Socket>, usize) {
    let text = String::from_utf8_lossy(bytes);
    let mut pid = None;
    let mut cmd = String::new();
    let mut pending = None::<PendingSocket<'_>>;
    let mut rows = Vec::new();
    let mut skipped = 0_usize;
    for field in text.split('\0').chain(std::iter::once("p")) {
        let field = field.trim_start_matches('\n');
        let Some((tag, value)) = field.split_at_checked(1) else {
            continue;
        };
        if matches!(tag, "p" | "f")
            && let Some(file) = pending.take()
        {
            let record = (|| {
                let address = file.endpoints?;
                let (local, peer) = match address.split_once("->") {
                    Some((local, remote)) => (endpoint(local)?, Some(endpoint(remote)?)),
                    None => (endpoint(address)?, None),
                };
                Some(Socket {
                    pid: pid?,
                    owner_verified: false,
                    command: cmd.clone(),
                    protocol: file.proto?,
                    local,
                    peer,
                    state: file.state,
                    first_seen: time,
                    last_seen: time,
                })
            })();
            if let Some(socket) = record.filter(|_| rows.len() < MAX_RECORDS) {
                rows.push(socket);
            } else {
                skipped += 1;
            }
        }
        match tag {
            "p" => {
                pid = value.parse().ok();
                cmd.clear();
            }
            "c" => cmd = clean(value, 96),
            "f" => pending = Some(PendingSocket::default()),
            _ if pending.is_some() => {
                let current = pending.as_mut().expect("socket record");
                match tag {
                    "P" => {
                        current.proto = match value {
                            "TCP" => Some(Protocol::Tcp),
                            "UDP" => Some(Protocol::Udp),
                            _ => None,
                        }
                    }
                    "n" => current.endpoints = Some(value),
                    "T" => {
                        if let Some(state) = value.strip_prefix("ST=") {
                            current.state = Some(clean(state, 24));
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    (rows, skipped)
}

pub(super) fn activity(report: &mut Report, cancel: &AtomicBool) -> Result<()> {
    let (state, detail) = match process_snapshot(cancel) {
        Ok((processes, skipped, capped)) => {
            let unknown = processes.iter().filter(|p| p.path.is_none()).count();
            let detail = format!(
                "{} process records · {skipped} unavailable or exited · {unknown} executable paths unavailable.{}",
                processes.len(),
                if capped {
                    " Process limit reached."
                } else {
                    ""
                }
            );
            report.processes = processes;
            (
                if skipped != 0 || unknown != 0 || capped {
                    CoverageState::Limited
                } else {
                    CoverageState::Observed
                },
                detail,
            )
        }
        Err(error) => (CoverageState::Unavailable, error.to_string()),
    };
    report.coverage.push(Coverage {
        sensor: "Processes",
        state,
        detail,
    });
    checkpoint(cancel)?;
    let sockets = run(
        "/usr/sbin/lsof",
        &["-n", "-P", "-l", "-i", "-Ts", "-F0pcfPntT"],
        cancel,
    );
    let (state, detail) = match sockets {
        Ok(out)
            if out.status.success() || (out.status.code() == Some(1) && out.stderr.is_empty()) =>
        {
            let (mut sockets, skipped) = parse_sockets(&out.stdout, model::now());
            let mut owners = HashMap::new();
            for socket in &mut sockets {
                checkpoint(cancel)?;
                socket.owner_verified = *owners.entry(socket.pid).or_insert_with(|| {
                    let Ok(pos) = report
                        .processes
                        .binary_search_by_key(&socket.pid, |p| p.pid)
                    else {
                        return false;
                    };
                    let p = &report.processes[pos];
                    p.path.is_some()
                        && process_path(p.pid) == p.path
                        && process_bsd_info(p.pid as i32).is_some_and(|current| {
                            process_generation(&current)
                                == (p.started_unix as u64, p.start_micros, p.uid)
                        })
                });
            }
            let unlinked = sockets.iter().filter(|s| !s.owner_verified).count();
            let detail = format!(
                "{} TCP/UDP records · {skipped} unsupported or over limit · {unlinked} without a verified process link.",
                sockets.len()
            );
            report.sockets = sockets;
            (
                if skipped == 0 && out.stderr.is_empty() {
                    CoverageState::Observed
                } else {
                    CoverageState::Limited
                },
                detail,
            )
        }
        Ok(_) => (
            CoverageState::Unavailable,
            "macOS did not return a socket snapshot.".into(),
        ),
        Err(error) => (CoverageState::Unavailable, error.to_string()),
    };
    report.coverage.push(Coverage {
        sensor: "Network sockets",
        state,
        detail,
    });
    report.coverage.push(Coverage {
        sensor: "Privacy activity", state: CoverageState::Unavailable,
        detail: "Camera, microphone, screen recording, input, and other apps’ TCC grants are outside this collector’s visibility.".into(),
    });
    checkpoint(cancel)
}

struct Directory(*mut libc::DIR);

impl Drop for Directory {
    fn drop(&mut self) {
        // fdopendir transferred ownership of the descriptor.
        unsafe {
            libc::closedir(self.0);
        }
    }
}

fn open_local_directory(path: &Path) -> Result<File> {
    ensure!(!platform::cloud_location(path), "Cloud directory skipped");
    let fd = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW_ANY | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    local(&fd)?;
    Ok(fd)
}

pub(super) fn export(report: &Report, path: &Path) -> Result<()> {
    let parent = path.parent().context("Choose a destination folder")?;
    let name = CString::new(path.file_name().context("Choose a file name")?.as_bytes())?;
    ensure!(
        !platform::cloud_location(path),
        "Choose a local path for the security report"
    );
    let expected = platform::capture_directory(parent)?;
    let directory = open_local_directory(parent)?;
    ensure!(
        platform::live_fingerprint(&directory.metadata()?).identity == expected.identity
            && platform::capture_directory(parent)?.identity == expected.identity,
        "The export folder changed"
    );
    // Relative to the verified folder. O_EXCL preserves existing files, including links.
    let fd = unsafe {
        libc::openat(
            directory.as_raw_fd(),
            name.as_ptr(),
            libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0o600_i32,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("Could not create a new report file");
    }
    let mut file = BufWriter::new(unsafe { File::from_raw_fd(fd) });
    (|| -> Result<()> {
        ensure!(
            file.get_ref().metadata()?.mode() & 0o077 == 0,
            "The destination does not support private file permissions"
        );
        serde_json::to_writer_pretty(&mut file, report)?;
        file.write_all(b"\n")?;
        file.flush()?;
        file.get_ref().sync_all()?;
        ensure!(
            platform::capture_directory(parent)?.identity == expected.identity,
            "The export folder moved during writing"
        );
        Ok(())
    })()
    .context("The new report may be empty, incomplete or in the relocated folder")
}

pub(super) fn directory_files(path: &Path) -> Result<(Vec<PathBuf>, bool)> {
    let fd = open_local_directory(path)?;
    let raw = fd.into_raw_fd();
    let dir = unsafe { libc::fdopendir(raw) };
    if dir.is_null() {
        let error = io::Error::last_os_error();
        unsafe {
            libc::close(raw);
        }
        return Err(error.into());
    }
    let dir = Directory(dir);
    let mut list = Vec::new();
    loop {
        // Set errno so EOF can be distinguished from a failed directory read.
        unsafe {
            *libc::__error() = 0;
        }
        let entry = unsafe { libc::readdir(dir.0) };
        if entry.is_null() {
            let errno = unsafe { *libc::__error() };
            if errno != 0 {
                return Err(io::Error::from_raw_os_error(errno).into());
            }
            break;
        }
        let name = unsafe { CStr::from_ptr((*entry).d_name.as_ptr()) }.to_bytes();
        if name == b"." || name == b".." {
            continue;
        }
        if list.len() == MAX_DIRECTORY_ITEMS {
            return Ok((list, true));
        }
        list.push(path.join(OsStr::from_bytes(name)));
    }
    list.sort_unstable();
    Ok((list, false))
}

pub(super) fn small_file(path: &Path, max: usize) -> Result<Vec<u8>> {
    let (metadata, meta) = platform::open_metadata(path)?;
    ensure!(
        meta.is_file() && meta.len() <= max as u64,
        "File exceeds the metadata inspection limit"
    );
    local(&metadata)?;
    let expected = platform::live_fingerprint(&meta);
    let file = platform::open_checked(path, &expected)?;
    local(&file)?;
    let mut bytes = Vec::new();
    (&file).take(max as u64 + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() <= max
            && platform::current(&file)? == expected
            && platform::capture(path)? == expected,
        "File changed during inspection"
    );
    Ok(bytes)
}

#[derive(Default)]
struct PlistFields {
    label: Option<String>,
    program: Option<PathBuf>,
    argument: Option<PathBuf>,
    run_at_load: Option<bool>,
    version: Option<String>,
}

fn property_fields(bytes: &[u8]) -> Result<PlistFields> {
    let mut stream = Reader::new(Cursor::new(bytes));
    ensure!(
        matches!(stream.next().transpose()?, Some(Event::StartDictionary(_))),
        "Expected a property-list dictionary"
    );
    let mut fields = PlistFields::default();
    let mut depth = 1_u32;
    let mut key = None::<String>;
    let mut first_argument = false;
    for (i, entry) in stream.enumerate() {
        ensure!(i < 8192 && depth > 0, "Invalid or oversized property list");
        let entry = entry?;
        match &entry {
            Event::EndCollection => {
                first_argument = false;
                depth -= 1;
            }
            Event::String(value) if depth == 1 && key.is_none() => key = Some(value.to_string()),
            _ => {
                if depth == 1 {
                    match (key.take().as_deref(), &entry) {
                        (Some("Label"), Event::String(value)) => {
                            fields.label = Some(clean(value, 140))
                        }
                        (Some("Program"), Event::String(value)) if value.len() < 4096 => {
                            fields.program = Some(PathBuf::from(value.as_ref()))
                        }
                        (Some("ProgramArguments"), Event::StartArray(_)) => first_argument = true,
                        (Some("RunAtLoad"), Event::Boolean(value)) => {
                            fields.run_at_load = Some(*value)
                        }
                        (
                            Some("CFBundleShortVersionString" | "CFBundleVersion"),
                            Event::String(value),
                        ) if fields.version.is_none() => {
                            fields.version = Some(clean(value, 64));
                        }
                        _ => {}
                    }
                } else if depth == 2
                    && std::mem::take(&mut first_argument)
                    && let Event::String(value) = &entry
                    && value.len() < 4096
                {
                    fields.argument = Some(PathBuf::from(value.as_ref()));
                }
                if matches!(&entry, Event::StartArray(_) | Event::StartDictionary(_)) {
                    depth += 1;
                    ensure!(
                        depth <= 24,
                        "Property list nesting exceeds the inspection limit"
                    );
                }
            }
        }
    }
    ensure!(depth == 0, "Incomplete property list");
    Ok(fields)
}

fn launch_items(
    report: &mut Report,
    dir: &Path,
    scope: &'static str,
    cancel: &AtomicBool,
) -> Result<()> {
    let (paths, capped) = match directory_files(dir) {
        Ok(found) => found,
        Err(e)
            if e.downcast_ref::<io::Error>()
                .is_some_and(|e| e.kind() == io::ErrorKind::NotFound) =>
        {
            report.coverage.push(Coverage {
                sensor: scope,
                state: CoverageState::Observed,
                detail: "Directory is absent.".into(),
            });
            return Ok(());
        }
        Err(_) => {
            report.coverage.push(Coverage {
                sensor: scope,
                state: CoverageState::Unavailable,
                detail: format!("Unable to safely read {}.", dir.display()),
            });
            return Ok(());
        }
    };
    let mut checked = 0;
    let mut skipped = 0;
    for path in paths
        .into_iter()
        .filter(|p| p.extension() == Some(OsStr::new("plist")))
    {
        checkpoint(cancel)?;
        let fields = small_file(&path, MAX_PLIST_BYTES).and_then(|data| property_fields(&data));
        match fields {
            Ok(info) => {
                let name = path.file_name().unwrap_or_default().to_string_lossy();
                report.startup.push(StartupItem {
                    label: info.label.unwrap_or_else(|| clean(&name, 140)),
                    modified: platform::open_metadata(&path)
                        .ok()
                        .and_then(|(_, meta)| platform::unix_seconds(meta.modified().ok())),
                    program: info
                        .program
                        .or(info.argument)
                        .filter(|p| p.is_absolute() && p.to_str().is_some()),
                    path,
                    location: scope,
                    run_at_load: info.run_at_load,
                });
                checked += 1;
            }
            Err(_) => skipped += 1,
        }
    }
    report.coverage.push(Coverage {
        sensor: scope,
        state: if skipped == 0 && !capped {
            CoverageState::Observed
        } else {
            CoverageState::Limited
        },
        detail: format!(
            "{checked} property lists read · {skipped} skipped.{}",
            if capped {
                " Directory entry limit reached."
            } else {
                ""
            }
        ),
    });
    Ok(())
}

fn run_setting(
    name: &'static str,
    program: &'static str,
    args: &[&str],
    parse: impl FnOnce(&str) -> (CheckState, String),
    cancel: &AtomicBool,
) -> Check {
    let result = run(program, args, cancel);
    let observed = model::now();
    let (state, detail) = match result {
        Ok(out) if out.status.success() => parse(&String::from_utf8_lossy(&out.stdout)),
        _ => (
            CheckState::Unavailable,
            "macOS did not return a supported status.".into(),
        ),
    };
    Check {
        name,
        state,
        detail,
        observed,
    }
}

fn toggle(text: &str, enabled: &str, disabled: &str) -> (CheckState, String) {
    let state = if text.lines().any(|line| line.trim() == enabled) {
        CheckState::Enabled
    } else if text.lines().any(|line| line.trim() == disabled) {
        CheckState::Disabled
    } else {
        CheckState::Unavailable
    };
    let detail = if text.trim().is_empty() {
        "Status unavailable.".into()
    } else {
        clean(text.trim(), 220)
    };
    (state, detail)
}

pub(super) fn configuration(
    report: &mut Report,
    home: Option<&Path>,
    cancel: &AtomicBool,
) -> Result<()> {
    for (path, scope) in [
        (Path::new("/Library/LaunchAgents"), "Local LaunchAgents"),
        (Path::new("/Library/LaunchDaemons"), "Local LaunchDaemons"),
    ] {
        launch_items(report, path, scope, cancel)?;
    }
    if let Some(home) = home {
        launch_items(
            report,
            &home.join("Library/LaunchAgents"),
            "User LaunchAgents",
            cancel,
        )?;
        for (name, path) in [
            ("Shell startup files", home.join(".zshrc")),
            ("Shell startup files", home.join(".zprofile")),
            ("Shell startup files", home.join(".zshenv")),
            ("Shell startup files", home.join(".bash_profile")),
            ("SSH configuration", home.join(".ssh/config")),
            ("SSH authorisation", home.join(".ssh/authorized_keys")),
        ] {
            checkpoint(cancel)?;
            if let Ok((file, meta)) = platform::open_metadata(&path)
                && meta.is_file()
                && local(&file).is_ok()
            {
                report.startup.push(StartupItem {
                    label: clean(&path.file_name().unwrap_or_default().to_string_lossy(), 64),
                    path,
                    location: name,
                    program: None,
                    run_at_load: None,
                    modified: platform::unix_seconds(meta.modified().ok()),
                });
            }
        }
    } else {
        report.coverage.push(Coverage {
            sensor: "User LaunchAgents",
            state: CoverageState::Unavailable,
            detail: "User home location unavailable.".into(),
        });
    }
    let helper_dir = Path::new("/Library/PrivilegedHelperTools");
    if let Ok((paths, capped)) = directory_files(helper_dir) {
        for path in paths {
            checkpoint(cancel)?;
            if let Ok((file, meta)) = platform::open_metadata(&path)
                && meta.is_file()
                && local(&file).is_ok()
            {
                report.startup.push(StartupItem {
                    label: clean(&path.file_name().unwrap_or_default().to_string_lossy(), 100),
                    path,
                    location: "Privileged helper",
                    program: None,
                    run_at_load: None,
                    modified: platform::unix_seconds(meta.modified().ok()),
                });
            }
        }
        if capped {
            report.coverage.push(Coverage {
                sensor: "Privileged helpers",
                state: CoverageState::Limited,
                detail: "Directory entry limit reached.".into(),
            });
        }
    }
    let plist = [
        "/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist",
        "/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist",
    ]
    .iter()
    .find_map(|p| {
        let bytes = small_file(Path::new(p), MAX_PLIST_BYTES).ok()?;
        property_fields(&bytes).ok()?.version
    });
    let (state, detail) = match plist {
        Some(version) => (
            CheckState::Observed,
            format!("Bundled version {version}. Update and runtime state unavailable."),
        ),
        None => (
            CheckState::Unavailable,
            "Version metadata unavailable.".into(),
        ),
    };
    report.checks.push(Check {
        name: "XProtect components",
        state,
        detail,
        observed: model::now(),
    });
    report.checks.push(run_setting(
        "System Integrity Protection",
        "/usr/bin/csrutil",
        &["status"],
        |s| {
            toggle(
                s,
                "System Integrity Protection status: enabled.",
                "System Integrity Protection status: disabled.",
            )
        },
        cancel,
    ));
    report.checks.push(run_setting(
        "Gatekeeper",
        "/usr/sbin/spctl",
        &["--status"],
        |s| toggle(s, "assessments enabled", "assessments disabled"),
        cancel,
    ));
    report.checks.push(run_setting(
        "FileVault",
        "/usr/bin/fdesetup",
        &["status"],
        |s| toggle(s, "FileVault is On.", "FileVault is Off."),
        cancel,
    ));
    report.checks.push(run_setting(
        "Application Firewall",
        "/usr/libexec/ApplicationFirewall/socketfilterfw",
        &["--getglobalstate"],
        |s| {
            toggle(
                s,
                "Firewall is enabled. (State = 1)",
                "Firewall is disabled. (State = 0)",
            )
        },
        cancel,
    ));
    report.checks.push(run_setting(
        "Installed system extensions",
        "/usr/bin/systemextensionsctl",
        &["list"],
        |s| (CheckState::Observed, clean(s.trim(), 1800)),
        cancel,
    ));
    let remote_processes = report
        .processes
        .iter()
        .filter(|p| {
            p.path.as_ref().is_some_and(|path| {
                path == Path::new("/usr/sbin/sshd")
                    || (path.starts_with("/System/Library")
                        && matches!(
                            path.file_name().and_then(OsStr::to_str),
                            Some("screensharingd" | "ARDAgent")
                        ))
            })
        })
        .count();
    report.checks.push(Check {
        name: "Remote access processes",
        state: CheckState::Observed,
        detail: format!("{remote_processes} known system executable paths observed. Service configuration is unavailable."),
        observed: report.started,
    });

    if report.mode != super::Mode::Monitoring {
        report.checks.push(run_setting(
            "macOS version",
            "/usr/bin/sw_vers",
            &["-productVersion"],
            |s| (CheckState::Observed, clean(s.trim(), 80)),
            cancel,
        ));
        report.checks.push(run_setting(
            "Network interfaces",
            "/sbin/ifconfig",
            &["-l"],
            |s| (CheckState::Observed, clean(s.trim(), 480)),
            cancel,
        ));
        report.checks.push(run_setting(
            "DNS resolver snapshot",
            "/usr/sbin/scutil",
            &["--dns"],
            |s| {
                let names = s
                    .lines()
                    .filter_map(|line| {
                        let (key, value) = line.trim().split_once(':')?;
                        key.starts_with("nameserver[")
                            .then_some(clean(value.trim(), 80))
                    })
                    .take(32)
                    .collect::<Vec<_>>();
                (
                    CheckState::Observed,
                    if names.is_empty() {
                        "No resolver addresses returned.".into()
                    } else {
                        names.join(" · ")
                    },
                )
            },
            cancel,
        ));
        report.checks.push(run_setting(
            "Proxy configuration",
            "/usr/sbin/scutil",
            &["--proxy"],
            |s| {
                let active = s
                    .lines()
                    .filter_map(|line| {
                        let (key, value) = line.trim().split_once(':')?;
                        (key.trim().ends_with("Enable") && value.trim() == "1")
                            .then(|| clean(key.trim(), 48))
                    })
                    .take(16)
                    .collect::<Vec<_>>();
                (
                    CheckState::Observed,
                    if active.is_empty() {
                        "No enabled proxy flags returned.".into()
                    } else {
                        active.join(" · ")
                    },
                )
            },
            cancel,
        ));
        report.checks.push(run_setting(
            "Network connection services", "/usr/sbin/scutil", &["--nc", "list"],
            |s| {
                let connected = s.lines().filter(|line| line.contains("(Connected)")).count();
                let disconnected = s.lines().filter(|line| line.contains("(Disconnected)")).count();
                (CheckState::Observed, format!("{connected} connected · {disconnected} disconnected services reported by macOS."))
            }, cancel,
        ));
    }
    checkpoint(cancel)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_bounded_numeric_socket_records_without_guessing_direction() {
        let data = b"p47\0cFixture\0\nf4\0tIPv4\0PTCP\0n127.0.0.1:19230\0TST=LISTEN\0\nf5\0tIPv6\0PTCP\0n[::1]:19231->[2001:4860::8]:443\0TST=ESTABLISHED\0\nf6\0PUDP\0n*:5353\0\nf7\0PTCP\0nexample.test:43\0\nf8\0PUDP\0n[fe80::1%en0]:5000\0\n";
        let (sockets, skipped) = parse_sockets(data, 4);
        assert_eq!(sockets.len(), 4);
        assert_eq!(skipped, 1);
        assert!(sockets[0].listening() && sockets[0].local.loopback());
        assert!(sockets[1].nonlocal_peer());
        assert!(!sockets[2].listening());
        assert_eq!(sockets[3].local.display(), "[fe80::1%en0]:5000");
        assert!(!endpoint("100.64.12.1:53").unwrap().nonlocal());
        assert!(!endpoint("[::ffff:127.0.0.2]:12").unwrap().nonlocal());
        assert!(!endpoint("[2001:db8::1]:443").unwrap().nonlocal());
    }

    #[test]
    fn plist_reader_retains_only_the_first_argument_and_rejects_deep_collections() {
        let sample = b"<plist><dict><key>Label</key><string>sample</string><key>ProgramArguments</key><array><string>/fixture/path</string><string>PRIVATE_VALUE</string></array><key>RunAtLoad</key><true/></dict></plist>";
        let result = property_fields(sample).unwrap();
        assert_eq!(result.label.as_deref(), Some("sample"));
        assert_eq!(result.argument.as_deref(), Some(Path::new("/fixture/path")));
        assert_eq!(result.run_at_load, Some(true));
        let nested = format!(
            "<plist><dict><key>x</key>{}{}{}",
            "<array>".repeat(50),
            "</array>".repeat(50),
            "</dict></plist>"
        );
        assert!(property_fields(nested.as_bytes()).is_err());
    }

    #[test]
    fn standard_process_api_reads_current_test_process() {
        let process = process_info(std::process::id() as i32).unwrap();
        assert_eq!(process.pid, std::process::id());
        assert!(process.started_unix > 0);
        assert!(process.path.is_some() && process.resident_bytes.is_some());
    }

    #[test]
    fn scoped_directory_reads_fail_closed_when_access_is_revoked() {
        use std::{fs, os::unix::fs::PermissionsExt};
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let scope = root.join("scope");
        fs::create_dir(&scope).unwrap();
        fs::write(scope.join("fixture.plist"), b"fixture").unwrap();
        assert_eq!(directory_files(&scope).unwrap().0.len(), 1);
        let outside = root.join("alias");
        std::os::unix::fs::symlink(&scope, &outside).unwrap();
        assert!(directory_files(&outside).is_err());
        if unsafe { libc::geteuid() } != 0 {
            fs::set_permissions(&scope, fs::Permissions::from_mode(0o000)).unwrap();
            let denied = directory_files(&scope).is_err();
            fs::set_permissions(&scope, fs::Permissions::from_mode(0o700)).unwrap();
            assert!(denied);
            assert_eq!(directory_files(&scope).unwrap().0.len(), 1);
        }
    }

    #[test]
    fn no_context_is_treated_as_disabled_when_status_changes() {
        assert_eq!(
            toggle(
                "Gatekeeper usage",
                "assessments enabled",
                "assessments disabled"
            )
            .0,
            CheckState::Unavailable
        );
    }
}
