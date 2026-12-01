use anyhow::Result;
use std::{fs::File, sync::atomic::AtomicBool};

#[cfg(not(target_os = "macos"))]
pub(super) fn list(_: &mut File, _: &str, _: &AtomicBool) -> Result<(Vec<(String, String)>, bool)> {
    anyhow::bail!("Archive browsing uses the macOS system archive library")
}

#[cfg(target_os = "macos")]
pub(crate) fn security_zip(
    bytes: &[u8],
    cancel: &AtomicBool,
    mut check: impl FnMut(&str, &[u8]),
) -> Result<(usize, usize, bool)> {
    use self::mac::*;
    use anyhow::{bail, ensure};
    use std::{
        ffi::CStr,
        sync::atomic::Ordering,
        time::{Duration, Instant},
    };
    const MAX_MEMBER: usize = 1 << 20;
    const MAX_EXPANDED: usize = 4 << 20;
    const MAX_ENTRIES: usize = 64;
    ensure!(bytes.len() <= (8 << 20), "ZIP exceeds its input limit");
    let archive = Handle(unsafe { archive_read_new() });
    let a = archive.0;
    ensure!(!a.is_null(), "Archive reader allocation failed");
    // The seekable ZIP reader can skip entries without inflating their data.
    // This memory reader installs no external filters or file callbacks.
    unsafe {
        ensure!(
            archive_read_support_format_zip_seekable(a) == 0
                && archive_read_open_memory(a, bytes.as_ptr().cast(), bytes.len()) == 0,
            "ZIP header is unreadable"
        );
    }
    let started = Instant::now();
    let mut checked = 0;
    let mut skipped = 0;
    let mut expanded = 0;
    for _ in 0..MAX_ENTRIES {
        ensure!(!cancel.load(Ordering::Relaxed), "Security scan cancelled");
        if started.elapsed() >= Duration::from_secs(2) {
            return Ok((checked, skipped, false));
        }
        let mut entry = std::ptr::null_mut();
        match unsafe { archive_read_next_header(a, &mut entry) } {
            1 => return Ok((checked, skipped, true)),
            0 if !entry.is_null() => {}
            _ => bail!("ZIP headers are malformed or unsupported"),
        }
        let Ok(len) = usize::try_from(unsafe { archive_entry_size(entry) }) else {
            skipped += 1;
            continue;
        };
        if unsafe { archive_entry_filetype(entry) } != 0o100000
            || unsafe { archive_entry_is_encrypted(entry) } != 0
            || len > MAX_MEMBER
        {
            skipped += 1;
            continue;
        }
        if expanded + len + 1 > MAX_EXPANDED {
            return Ok((checked, skipped, false));
        }
        let mut member = vec![0_u8; len + 1];
        let mut filled = 0;
        while filled < member.len() {
            ensure!(!cancel.load(Ordering::Relaxed), "Security scan cancelled");
            let data = &mut member[filled..];
            let n = unsafe { archive_read_data(a, data.as_mut_ptr().cast(), data.len()) };
            ensure!(
                n >= 0 && n as usize <= data.len(),
                "ZIP member data is invalid"
            );
            if n == 0 {
                break;
            }
            filled += n as usize;
        }
        ensure!(
            filled == len,
            "ZIP member exceeds or disagrees with the declared size"
        );
        expanded += len + 1;
        let name = unsafe { archive_entry_pathname(entry) };
        let name = if name.is_null() {
            "(name unavailable)".into()
        } else {
            super::clean(&unsafe { CStr::from_ptr(name) }.to_string_lossy(), 220)
        };
        check(&name, &member[..len]);
        checked += 1;
    }
    Ok((checked, skipped, false))
}

#[cfg(target_os = "macos")]
pub(super) fn list(
    file: &mut File,
    mime: &str,
    cancel: &AtomicBool,
) -> Result<(Vec<(String, String)>, bool)> {
    use self::mac::*;
    use crate::model::size;
    use anyhow::{bail, ensure};
    use std::{
        ffi::CStr,
        io::{Seek, SeekFrom},
        sync::atomic::Ordering,
        time::{Duration, Instant},
    };

    let compressed = matches!(mime, "application/gzip" | "application/x-bzip2");
    if !matches!(
        mime,
        "application/zip"
            | "application/x-tar"
            | "application/gzip"
            | "application/x-bzip2"
            | "application/x-cpio"
    ) {
        bail!("Header identified. This compression or archive format is metadata-only.");
    }
    let mut input = Input {
        len: file.metadata()?.len(),
        file,
        buffer: [0; 16 << 10],
        budget: 8 << 20,
        deadline: Instant::now() + Duration::from_secs(2),
        cancel,
    };
    input.file.seek(SeekFrom::Start(0))?;
    // The callbacks only borrow input until the archive is freed. No extract APIs are used.
    let handle = Handle(unsafe { archive_read_new() });
    ensure!(!handle.0.is_null(), "Could not allocate an archive reader");
    let a = handle.0;
    unsafe {
        let status = match mime {
            "application/zip" => {
                ensure!(
                    archive_read_set_seek_callback(a, Some(seek)) == 0,
                    "ZIP seeking unavailable"
                );
                archive_read_support_format_zip_seekable(a)
            }
            "application/x-cpio" => archive_read_support_format_cpio(a),
            _ => archive_read_support_format_tar(a),
        };
        ensure!(status == 0, "The operating system cannot read this archive");
        let status = match mime {
            "application/gzip" => archive_read_support_filter_gzip(a),
            "application/x-bzip2" => archive_read_support_filter_bzip2(a),
            _ => 0,
        };
        // ARCHIVE_WARN can mean a filter requires an external program.
        ensure!(
            status == 0,
            "A built-in decoder for this archive is unavailable"
        );
        let context = std::ptr::from_mut(&mut input).cast();
        ensure!(
            archive_read_open2(
                a,
                context,
                None,
                Some(read),
                (!compressed).then_some(skip),
                None
            ) == 0,
            "Archive could not be read within the inspection limits"
        );
    }
    const MAX_ENTRIES: usize = 500;
    let mut rows = Vec::new();
    loop {
        ensure!(!cancel.load(Ordering::Relaxed), "Preview cancelled");
        if rows.len() == MAX_ENTRIES || Instant::now() >= input.deadline {
            return Ok((rows, false));
        }
        let mut entry = std::ptr::null_mut();
        match unsafe { archive_read_next_header(a, &mut entry) } {
            1 => return Ok((rows, true)),
            0 if !entry.is_null() => {}
            _ if !rows.is_empty() => return Ok((rows, false)),
            _ => bail!("Archive headers are unavailable or the inspection limit was reached"),
        }
        let name = unsafe { archive_entry_pathname(entry) };
        let name = if name.is_null() {
            "(name unavailable)".into()
        } else {
            super::clean(&unsafe { CStr::from_ptr(name) }.to_string_lossy(), 420)
                .replace(['\n', '\t'], " ")
        };
        let bytes = unsafe { archive_entry_size(entry) };
        rows.push((name, u64::try_from(bytes).map_or_else(|_| "—".into(), size)));
        if compressed && bytes > 8 << 20 {
            // Moving to the next TAR header would decompress this member.
            return Ok((rows, false));
        }
    }
}

#[cfg(target_os = "macos")]
mod mac {
    use std::{
        ffi::{c_char, c_int, c_void},
        fs::File,
        io::{Read, Seek, SeekFrom},
        sync::atomic::{AtomicBool, Ordering},
        time::Instant,
    };

    pub(super) struct Input<'a> {
        pub file: &'a mut File,
        pub len: u64,
        pub buffer: [u8; 16 << 10],
        pub budget: usize,
        pub deadline: Instant,
        pub cancel: &'a AtomicBool,
    }

    type ReadCallback = unsafe extern "C" fn(*mut c_void, *mut c_void, *mut *const c_void) -> isize;
    type SkipCallback = unsafe extern "C" fn(*mut c_void, *mut c_void, i64) -> i64;
    type SeekCallback = unsafe extern "C" fn(*mut c_void, *mut c_void, i64, c_int) -> i64;
    type Control = unsafe extern "C" fn(*mut c_void, *mut c_void) -> c_int;

    #[link(name = "archive")]
    unsafe extern "C" {
        pub fn archive_read_new() -> *mut c_void;
        pub fn archive_read_free(a: *mut c_void) -> c_int;
        pub fn archive_read_support_format_zip_seekable(a: *mut c_void) -> c_int;
        pub fn archive_read_support_format_tar(a: *mut c_void) -> c_int;
        pub fn archive_read_support_format_cpio(a: *mut c_void) -> c_int;
        pub fn archive_read_support_filter_gzip(a: *mut c_void) -> c_int;
        pub fn archive_read_support_filter_bzip2(a: *mut c_void) -> c_int;
        pub fn archive_read_set_seek_callback(
            a: *mut c_void,
            callback: Option<SeekCallback>,
        ) -> c_int;
        pub fn archive_read_open2(
            a: *mut c_void,
            data: *mut c_void,
            open: Option<Control>,
            read: Option<ReadCallback>,
            skip: Option<SkipCallback>,
            close: Option<Control>,
        ) -> c_int;
        pub fn archive_read_next_header(a: *mut c_void, entry: *mut *mut c_void) -> c_int;
        pub fn archive_read_open_memory(a: *mut c_void, bytes: *const c_void, len: usize) -> c_int;
        pub fn archive_read_data(a: *mut c_void, output: *mut c_void, len: usize) -> isize;
        pub fn archive_entry_pathname(entry: *mut c_void) -> *const c_char;
        pub fn archive_entry_size(entry: *mut c_void) -> i64;
        pub fn archive_entry_filetype(entry: *mut c_void) -> libc::mode_t;
        pub fn archive_entry_is_encrypted(entry: *mut c_void) -> c_int;
    }

    pub struct Handle(pub *mut c_void);

    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    archive_read_free(self.0);
                }
            }
        }
    }

    pub unsafe extern "C" fn read(
        _: *mut c_void,
        context: *mut c_void,
        output: *mut *const c_void,
    ) -> isize {
        let s = unsafe { &mut *context.cast::<Input<'_>>() };
        let len = s.buffer.len().min(s.budget);
        if len == 0 || s.cancel.load(Ordering::Relaxed) || Instant::now() >= s.deadline {
            return -1;
        }
        match s.file.read(&mut s.buffer[..len]) {
            Ok(n) => {
                s.budget -= n;
                unsafe {
                    *output = s.buffer.as_ptr().cast();
                }
                n as isize
            }
            Err(_) => -1,
        }
    }

    pub unsafe extern "C" fn skip(_: *mut c_void, context: *mut c_void, count: i64) -> i64 {
        let s = unsafe { &mut *context.cast::<Input<'_>>() };
        if s.cancel.load(Ordering::Relaxed) || Instant::now() >= s.deadline {
            return -1;
        }
        let Ok(current) = s.file.stream_position() else {
            return -1;
        };
        let jump = s.len.saturating_sub(current).min(count.max(0) as u64);
        s.file
            .seek(SeekFrom::Start(current + jump))
            .map_or(-1, |_| jump as i64)
    }

    pub unsafe extern "C" fn seek(
        _: *mut c_void,
        context: *mut c_void,
        offset: i64,
        whence: c_int,
    ) -> i64 {
        let s = unsafe { &mut *context.cast::<Input<'_>>() };
        if s.cancel.load(Ordering::Relaxed) || Instant::now() >= s.deadline {
            return -30;
        }
        let position = match whence {
            0 => u64::try_from(offset).ok(),
            1 => s
                .file
                .stream_position()
                .ok()
                .and_then(|pos| pos.checked_add_signed(offset)),
            2 => s.len.checked_add_signed(offset),
            _ => None,
        };
        let Some(position) = position.filter(|&pos| pos <= s.len && pos <= i64::MAX as u64) else {
            return -30;
        };
        s.file
            .seek(SeekFrom::Start(position))
            .map_or(-30, |pos| pos as i64)
    }
}
