use anyhow::{Context, Result};
use objc2::{
    MainThreadMarker, class, msg_send,
    rc::{Allocated, Retained},
    runtime::Bool,
};
use objc2_app_kit::{NSBackingStoreType, NSView, NSWindow, NSWindowStyleMask};
use objc2_foundation::{NSPoint, NSRect, NSSize, NSString, NSURL};
use open_gdu::inspection::PreviewCopy;

#[link(name = "QuickLookUI", kind = "framework")]
unsafe extern "C" {}

pub struct PreviewWindow {
    window: Retained<NSWindow>,
    _copy: PreviewCopy,
}

impl PreviewWindow {
    pub fn show(copy: PreviewCopy) -> Result<Self> {
        let main = MainThreadMarker::new().context("Quick Look requires the macOS main thread")?;
        let url = NSURL::from_file_path(&copy.path).context("Could not form the preview URL")?;
        let rect = NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(820.0, 640.0));
        // QLPreviewView owns the native preview and loads the private copy asynchronously.
        let (window, view) = unsafe {
            let raw: Allocated<NSView> = msg_send![class!(QLPreviewView), alloc];
            let view: Option<Retained<NSView>> = msg_send![raw, initWithFrame: rect, style: 0usize];
            let view = view.context("macOS could not create a Quick Look view")?;
            let _: () = msg_send![&*view, setAutostarts: Bool::NO];
            let window = NSWindow::initWithContentRect_styleMask_backing_defer(
                main.alloc(),
                rect,
                NSWindowStyleMask::Titled
                    | NSWindowStyleMask::Closable
                    | NSWindowStyleMask::Resizable,
                NSBackingStoreType::Buffered,
                false,
            );
            window.setReleasedWhenClosed(false);
            (window, view)
        };
        window.setTitle(&NSString::from_str(&format!("Quick Look · {}", copy.title)));
        window.setContentView(Some(&view));
        unsafe {
            let _: () = msg_send![&*view, setPreviewItem: &*url];
        }
        window.center();
        window.makeKeyAndOrderFront(None);
        Ok(Self {
            window,
            _copy: copy,
        })
    }

    pub fn visible(&self) -> bool {
        self.window.isVisible()
    }
}

impl Drop for PreviewWindow {
    fn drop(&mut self) {
        if self.window.isVisible() {
            self.window.close();
        }
    }
}
