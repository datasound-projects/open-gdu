//! Coalesced macOS subtree notifications. Events invalidate an observation;
//! capacity readers can sample the volume without walking the subtree.
use anyhow::{Context, Result, ensure};
use core_foundation::{
    array::{CFArray, CFArrayRef},
    base::TCFType,
    string::CFString,
};
use std::{
    ffi::{c_char, c_void},
    path::PathBuf,
    ptr::{self, NonNull},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::SyncSender,
    },
};

#[repr(C)]
struct StreamContext {
    version: isize,
    info: *mut c_void,
    retain: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
    release: Option<unsafe extern "C" fn(*const c_void)>,
    copy_description: Option<unsafe extern "C" fn(*const c_void) -> *const c_void>,
}

type Callback =
    unsafe extern "C" fn(*const c_void, *mut c_void, usize, *mut c_void, *const u32, *const u64);

#[link(name = "CoreServices", kind = "framework")]
unsafe extern "C" {
    fn FSEventStreamCreate(
        allocator: *const c_void,
        callback: Callback,
        context: *mut StreamContext,
        paths: CFArrayRef,
        since_when: u64,
        latency: f64,
        flags: u32,
    ) -> *mut c_void;
    fn FSEventStreamSetDispatchQueue(stream: *mut c_void, queue: *mut c_void);
    fn FSEventStreamStart(stream: *mut c_void) -> u8;
    fn FSEventStreamStop(stream: *mut c_void);
    fn FSEventStreamInvalidate(stream: *mut c_void);
    fn FSEventStreamRelease(stream: *mut c_void);
    fn FSEventStreamSetExclusionPaths(stream: *mut c_void, paths: CFArrayRef) -> u8;
}

unsafe extern "C" {
    fn dispatch_queue_create(label: *const c_char, attribute: *const c_void) -> *mut c_void;
    fn dispatch_release(object: *mut c_void);
}

#[derive(Default)]
struct Signals {
    changes: AtomicU64,
    root_changed: AtomicBool,
    wake: Option<Box<dyn Fn() + Send + Sync>>,
}

unsafe extern "C" fn retain(info: *const c_void) -> *const c_void {
    unsafe { Arc::increment_strong_count(info.cast::<Signals>()) };
    info
}

unsafe extern "C" fn release(info: *const c_void) {
    unsafe { Arc::decrement_strong_count(info.cast::<Signals>()) };
}

unsafe extern "C" fn events(
    _: *const c_void,
    info: *mut c_void,
    count: usize,
    _: *mut c_void,
    flags: *const u32,
    _: *const u64,
) {
    if count == 0 || flags.is_null() || info.is_null() {
        return;
    }
    let flags = unsafe { std::slice::from_raw_parts(flags, count) };
    let state = unsafe { &*info.cast::<Signals>() };
    const HISTORY_DONE: u32 = 0x10;
    const ROOT_OR_MOUNT_CHANGED: u32 = 0x20 | 0x40 | 0x80;
    if flags.iter().any(|&flag| flag != HISTORY_DONE) {
        state.changes.fetch_add(1, Ordering::Release);
        if flags.iter().any(|&flag| flag & ROOT_OR_MOUNT_CHANGED != 0) {
            state.root_changed.store(true, Ordering::Release);
        }
        if let Some(wake) = &state.wake {
            wake();
        }
    }
}

pub struct Watch {
    stream: NonNull<c_void>,
    queue: NonNull<c_void>,
    state: Arc<Signals>,
    started: bool,
}

impl Watch {
    pub fn start(roots: &[PathBuf], excluded: &[PathBuf]) -> Result<Self> {
        Self::listen(roots, excluded, None)
    }

    pub fn listen(
        roots: &[PathBuf],
        excluded: &[PathBuf],
        wake: Option<SyncSender<()>>,
    ) -> Result<Self> {
        let notify = wake.map(|tx| {
            Box::new(move || {
                let _ = tx.try_send(());
            }) as Box<dyn Fn() + Send + Sync>
        });
        Self::notifying(roots, excluded, notify)
    }

    /// The callback runs on the serial FSEvents queue and must return promptly.
    pub fn notifying(
        roots: &[PathBuf],
        excluded: &[PathBuf],
        wake: Option<Box<dyn Fn() + Send + Sync>>,
    ) -> Result<Self> {
        ensure!(
            !roots.is_empty() && roots.len() <= 64,
            "Watching requires 1–64 local roots"
        );
        let paths = strings(roots)?;
        let state = Arc::new(Signals {
            wake,
            ..Signals::default()
        });
        let mut context = StreamContext {
            version: 0,
            info: Arc::as_ptr(&state).cast_mut().cast(),
            retain: Some(retain),
            release: Some(release),
            copy_description: None,
        };
        const WATCH_ROOT: u32 = 0x04;
        const SINCE_NOW: u64 = u64::MAX;
        let queue = NonNull::new(unsafe {
            dispatch_queue_create(c"app.open-gdu.growth".as_ptr(), ptr::null())
        })
        .context("Could not create the filesystem events queue")?;
        let stream = unsafe {
            FSEventStreamCreate(
                ptr::null(),
                events,
                &mut context,
                paths.as_concrete_TypeRef(),
                SINCE_NOW,
                2.0,
                WATCH_ROOT,
            )
        };
        let Some(stream) = NonNull::new(stream) else {
            unsafe { dispatch_release(queue.as_ptr()) };
            anyhow::bail!("macOS declined filesystem monitoring for these roots");
        };
        let mut watch = Self {
            stream,
            queue,
            state,
            started: false,
        };
        unsafe { FSEventStreamSetDispatchQueue(watch.stream.as_ptr(), watch.queue.as_ptr()) };
        if !excluded.is_empty() {
            let exclusions = strings(excluded)?;
            ensure!(
                unsafe {
                    FSEventStreamSetExclusionPaths(
                        watch.stream.as_ptr(),
                        exclusions.as_concrete_TypeRef(),
                    )
                } != 0,
                "macOS declined the event exclusions"
            );
        }
        watch.started = unsafe { FSEventStreamStart(watch.stream.as_ptr()) } != 0;
        ensure!(watch.started, "macOS did not start filesystem monitoring");
        Ok(watch)
    }

    pub fn generation(&self) -> u64 {
        self.state.changes.load(Ordering::Acquire)
    }

    pub fn root_changed(&self) -> bool {
        self.state.root_changed.load(Ordering::Acquire)
    }
}

fn strings(paths: &[PathBuf]) -> Result<CFArray<CFString>> {
    let strings = paths
        .iter()
        .map(|path| {
            let s = path
                .to_str()
                .context("A watch location cannot be represented as UTF-8")?;
            ensure!(
                path.is_absolute() && !s.as_bytes().contains(&0),
                "Watch location is invalid"
            );
            Ok(CFString::new(s))
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(CFArray::from_CFTypes(&strings))
}

impl Drop for Watch {
    fn drop(&mut self) {
        unsafe {
            if self.started {
                FSEventStreamStop(self.stream.as_ptr());
            }
            FSEventStreamInvalidate(self.stream.as_ptr());
            FSEventStreamRelease(self.stream.as_ptr());
            dispatch_release(self.queue.as_ptr());
        }
    }
}
