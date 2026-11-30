mod archives;
#[cfg(target_os = "macos")]
pub(crate) use archives::security_zip;
#[cfg(target_os = "macos")]
mod sqlite;

use crate::{
    duplicates,
    model::{Id, Index},
    platform::{self, Fingerprint},
};
use anyhow::{Result, ensure};
use std::{
    fs::File,
    io::{BufReader, Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicBool, Ordering},
    },
};

const PREFIX: usize = 64 * 1024;
const HEX_BYTES: usize = 4096;
const QUICK_LOOK_LIMIT: u64 = 48 << 20;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Pdf,
    Office,
    Image,
    Video,
    Audio,
    Zip,
    Tar,
    Compressed,
    Archive,
    Sqlite,
    Executable,
    Package,
    Text,
    Binary,
    Folder,
    Special,
}

#[derive(Clone, Copy)]
pub struct Kind {
    pub format: Format,
    pub name: &'static str,
    pub mime: &'static str,
}

impl Kind {
    const fn new(format: Format, name: &'static str, mime: &'static str) -> Self {
        Self { format, name, mime }
    }

    pub fn category(self) -> Option<u16> {
        use Format::*;
        Some(match self.format {
            Pdf | Office | Text => 2,
            Image => 3,
            Video => 4,
            Audio => 5,
            Zip | Tar | Compressed | Archive | Package => 7,
            Sqlite => 25,
            Executable => 23,
            _ => return None,
        })
    }
}

pub struct Inspection {
    pub path: PathBuf,
    pub kind: Kind,
    pub verified_format: bool,
    pub registered_category: Option<u16>,
    pub created: Option<i64>,
    pub modified: Option<i64>,
    pub accessed: Option<i64>,
    pub identity: Option<Fingerprint>,
    pub clone_refs: Option<u32>,
    pub details: Vec<(&'static str, String)>,
    pub content: Content,
    pub notice: Option<String>,
    pub quick_look: Option<QuickLook>,
}

pub enum Content {
    Metadata,
    Text(String),
    Hex(Vec<u8>),
    Image(image::RgbaImage),
    Table {
        columns: (&'static str, &'static str),
        rows: Vec<(String, String)>,
        complete: bool,
    },
}

#[derive(Clone)]
pub struct QuickLook {
    path: PathBuf,
    identity: Fingerprint,
    extension: &'static str,
}

pub struct PreviewCopy {
    pub path: PathBuf,
    pub title: String,
    _directory: crate::scratch::Scratch,
}

impl QuickLook {
    pub fn stage(&self, cancel: &AtomicBool) -> Result<PreviewCopy> {
        let mut input = platform::open_checked(&self.path, &self.identity)?;
        ensure!(
            self.identity.len <= QUICK_LOOK_LIMIT,
            "File exceeds the Quick Look limit"
        );
        let directory = crate::scratch::Scratch::new()?;
        let path = directory.path().join(format!("Preview.{}", self.extension));
        {
            let mut output = File::create_new(&path)?;
            let mut buffer = vec![0; 64 * 1024];
            let mut remaining = self.identity.len;
            while remaining != 0 {
                ensure!(!cancel.load(Ordering::Relaxed), "Preview cancelled");
                let chunk = remaining.min(buffer.len() as u64) as usize;
                input.read_exact(&mut buffer[..chunk])?;
                output.write_all(&buffer[..chunk])?;
                remaining -= chunk as u64;
            }
        }
        ensure_current(&input, &self.path, &self.identity)?;
        let title = self
            .path
            .file_name()
            .map_or_else(|| "Quick Look".into(), |s| clean(&s.to_string_lossy(), 180));
        Ok(PreviewCopy {
            path,
            title,
            _directory: directory,
        })
    }
}

pub fn inspect(index: &Index, id: Id, cancel: &AtomicBool) -> Result<Inspection> {
    use Format::*;
    // Rapidly opening another item cancels the previous preview. Only one decoder at a time
    // may hold large temporary image or document buffers.
    static DECODER: Mutex<()> = Mutex::new(());
    let _decoder = DECODER
        .lock()
        .map_err(|_| anyhow::anyhow!("Inspector is unavailable"))?;
    ensure!(!cancel.load(Ordering::Relaxed), "Preview cancelled");
    let node = index.get(id);
    ensure!(
        !node.unsafe_name,
        "GDU reported an ambiguous path. Content inspection is unavailable."
    );
    let path = index.path(id);
    let ext = extension(index.label(id));
    let expected = declared(&ext);
    let mut result = Inspection {
        path: path.clone(),
        kind: expected,
        verified_format: false,
        registered_category: None,
        created: None,
        modified: node.a.mtime,
        accessed: None,
        identity: None,
        clone_refs: None,
        details: Vec::new(),
        content: Content::Metadata,
        notice: None,
        quick_look: None,
    };
    if node.a.notreg {
        result.kind = Kind::new(Special, "Link or special filesystem item", "—");
        result.notice = Some("Content reading is unavailable for links and special files.".into());
        return Ok(result);
    }
    if platform::cloud_location(&path) {
        result.notice = Some("Cloud-managed items show scan metadata. The inspector does not download their contents.".into());
        return Ok(result);
    }
    let meta = match platform::check_chain(&path) {
        Ok(meta) => meta,
        Err(error) => {
            result.notice = Some(format!("Only scan metadata is available. {error:#}"));
            return Ok(result);
        }
    };
    result.created = platform::unix_seconds(meta.created().ok());
    result.modified = platform::unix_seconds(meta.modified().ok());
    result.accessed = platform::unix_seconds(meta.accessed().ok());
    if node.folder {
        ensure!(meta.is_dir(), "Folder changed since GDU scanned it");
        result.kind = Kind::new(Folder, "Folder", "inode/directory");
        result
            .details
            .push(("Items in the scan", (node.end - id - 1).to_string()));
        #[cfg(unix)]
        {
            result.identity = platform::capture_directory(&path).ok();
        }
        if ext == "app" {
            result.kind = Kind::new(
                Package,
                "macOS application bundle",
                "application/x-macos-app",
            );
            #[cfg(target_os = "macos")]
            inspect_bundle(index, &path, &mut result);
        }
        return Ok(result);
    }
    ensure!(!cancel.load(Ordering::Relaxed), "Preview cancelled");
    let identity = platform::capture(&path)?;
    ensure!(
        duplicates::matches_scan(index, id, &identity),
        "File changed since GDU scanned it. Rescan before inspecting it."
    );
    let mut file = platform::open_checked(&path, &identity)?;
    let model_header = matches!(ext.as_str(), "gguf" | "safetensors");
    let limit = if model_header {
        crate::workspace::catalog::metadata::PREFIX
    } else {
        PREFIX
    };
    let mut prefix = Vec::with_capacity(limit.min(identity.len as usize));
    (&mut file).take(limit as u64).read_to_end(&mut prefix)?;
    if model_header {
        match crate::workspace::catalog::metadata::details(&ext, &prefix, identity.len) {
            Ok(details) => result.details.extend(details),
            Err(_) => {
                result.notice = Some(
                    "Model metadata could not be verified within the header read limit.".into(),
                )
            }
        }
    }
    let observed = signature(&prefix, &ext);
    result.verified_format = observed.is_some();
    result.kind = observed.unwrap_or(expected);
    result.clone_refs = platform::clone_references(&file);
    result.identity = Some(identity.clone());
    #[cfg(target_os = "macos")]
    if let Some((identifier, mime)) = registered_type(&ext) {
        result.details.push(("macOS registered type", identifier));
        if let Some(mime) = mime {
            result.registered_category = category_for_mime(&mime);
            if mime != result.kind.mime {
                result
                    .details
                    .push(("MIME type registered for extension", mime));
            }
        }
    }
    if observed.is_some() && expected.format != Binary && expected.format != result.kind.format {
        result
            .details
            .push(("Filename suggests", expected.name.into()));
    }
    if prefix.is_empty() {
        ensure_current(&file, &path, &identity)?;
        result.content = Content::Text("Empty file".into());
        return Ok(result);
    }
    let content = match result.kind.format {
        Image
            if matches!(
                result.kind.mime,
                "image/png" | "image/jpeg" | "image/gif" | "image/webp"
            ) && identity.len <= 24 << 20 =>
        {
            image_preview(&mut file).map(|(img, dims)| {
                result.details.push(("Image dimensions", dims));
                Content::Image(img)
            })
        }
        Zip | Tar | Compressed | Archive | Package if observed.is_some() => {
            archives::list(&mut file, result.kind.mime, cancel).map(|(rows, complete)| {
                Content::Table {
                    columns: ("Archive entry", "Apparent size"),
                    rows,
                    complete,
                }
            })
        }
        Sqlite if observed.is_some() => {
            if prefix.len() >= 100 {
                let page = u16::from_be_bytes([prefix[16], prefix[17]]);
                result.details.push((
                    "SQLite page size",
                    if page == 1 { 65536 } else { u32::from(page) }.to_string(),
                ));
            }
            #[cfg(target_os = "macos")]
            {
                sqlite::schema(&mut file, identity.len).map(|(rows, complete)| Content::Table {
                    columns: ("SQLite schema object", "Type"),
                    rows,
                    complete,
                })
            }
            #[cfg(not(target_os = "macos"))]
            Ok(Content::Hex(prefix[..prefix.len().min(HEX_BYTES)].to_vec()))
        }
        _ => {
            if result.kind.format == Audio {
                audio_properties(&prefix, &mut result.details);
            }
            Ok(
                if let Some(text) = text_sample(&prefix, identity.len > prefix.len() as u64)
                    && matches!(result.kind.format, Text | Binary)
                {
                    Content::Text(text)
                } else {
                    Content::Hex(prefix[..prefix.len().min(HEX_BYTES)].to_vec())
                },
            )
        }
    };
    result.content = match content {
        Ok(content) => content,
        Err(error) => {
            result.notice = Some(format!("{error:#}"));
            Content::Hex(prefix[..prefix.len().min(HEX_BYTES)].to_vec())
        }
    };
    #[cfg(target_os = "macos")]
    if let Some(extension) = quick_extension(result.kind, &ext, observed.is_some()) {
        if identity.len <= QUICK_LOOK_LIMIT {
            result.quick_look = Some(QuickLook {
                path: path.clone(),
                identity: identity.clone(),
                extension,
            });
        } else if result.notice.is_none() {
            result.notice = Some("Quick Look uses a private copy and is limited to 48 MiB. A bounded preview is shown below.".into());
        }
    }
    ensure_current(&file, &path, &identity)?;
    Ok(result)
}

#[cfg(target_os = "macos")]
#[link(name = "UniformTypeIdentifiers", kind = "framework")]
unsafe extern "C" {}

#[cfg(target_os = "macos")]
fn registered_type(ext: &str) -> Option<(String, Option<String>)> {
    use objc2::{
        class, msg_send,
        rc::{Retained, autoreleasepool},
        runtime::AnyObject,
    };
    use objc2_foundation::NSString;
    if ext.is_empty() || ext.len() > 32 {
        return None;
    }
    autoreleasepool(|_| {
        let ext = NSString::from_str(ext);
        // UTType describes the extension. It does not open the selected document.
        let kind: Option<Retained<AnyObject>> =
            unsafe { msg_send![class!(UTType), typeWithFilenameExtension: &*ext] };
        let kind = kind?;
        let id: Retained<NSString> = unsafe { msg_send![&*kind, identifier] };
        let id = id.to_string();
        if id.starts_with("dyn.") {
            return None;
        }
        let mime: Option<Retained<NSString>> = unsafe { msg_send![&*kind, preferredMIMEType] };
        Some((clean(&id, 120), mime.map(|s| clean(&s.to_string(), 120))))
    })
}

#[cfg(target_os = "macos")]
fn category_for_mime(mime: &str) -> Option<u16> {
    if mime.starts_with("image/") {
        return Some(3);
    }
    if mime.starts_with("video/") {
        return Some(4);
    }
    if mime.starts_with("audio/") {
        return Some(5);
    }
    match mime {
        "text/plain" | "text/markdown" | "application/pdf" | "application/rtf" => Some(2),
        "text/csv" | "text/tab-separated-values" => Some(30),
        "application/json" | "application/yaml" | "application/xml" => Some(31),
        "application/zip" | "application/gzip" => Some(7),
        "application/vnd.sqlite3" => Some(25),
        _ => None,
    }
}

fn ensure_current(file: &File, path: &Path, expected: &Fingerprint) -> Result<()> {
    ensure!(
        platform::current(file)? == *expected && platform::capture(path)? == *expected,
        "File changed during inspection"
    );
    Ok(())
}

pub fn extension(name: &str) -> String {
    Path::new(name)
        .extension()
        .and_then(|e| e.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

pub fn extension_category(ext: &str) -> Option<u16> {
    use Format::*;
    match ext {
        "ods" | "xls" | "xlsb" | "xlsx" | "numbers" | "tsv" | "csv" => Some(30),
        "json" | "jsonl" | "xml" | "yaml" | "yml" | "ini" | "cfg" | "conf" | "env"
        | "properties" | "reg" | "toml" => Some(31),
        "rs" | "go" | "py" | "swift" | "js" | "jsx" | "ts" | "tsx" | "css" | "html" | "htm"
        | "c" | "h" | "hpp" | "cpp" | "java" | "kt" | "cs" | "sh" | "ps1" | "rb" | "php"
        | "lua" | "sql" | "mm" | "m" | "zig" | "svelte" | "vue" => Some(9),
        "gguf" | "safetensors" | "onnx" | "pt" | "pth" | "ckpt" | "tflite" | "mlmodel"
        | "mlpackage" => Some(13),
        "ipynb" | "parquet" | "arrow" | "npz" | "h5" | "hdf5" | "feather" => Some(27),
        "plist" => Some(24),
        "log" => Some(28),
        "bin" | "dat" => Some(23),
        "vmdk" | "vhdx" | "vdi" | "qcow2" => Some(16),
        "bak" => Some(18),
        "tmp" => Some(15),
        "a" | "lib" | "o" | "obj" | "pdb" | "class" | "pyc" => Some(11),
        _ => match declared(ext).format {
            Text if !matches!(ext, "txt" | "md" | "rst" | "rtf") => None,
            _ => declared(ext).category(),
        },
    }
}

fn declared(ext: &str) -> Kind {
    use Format::*;
    match ext {
        "pdf" => Kind::new(Pdf, "PDF document", "application/pdf"),
        "doc" | "docx" | "dotx" | "xls" | "xlsx" | "xlsb" | "ppt" | "pptx" | "odt" | "ods"
        | "odp" | "pages" | "numbers" | "key" | "epub" | "rtf" => {
            Kind::new(Office, "Document format", "—")
        }
        "png" | "jpg" | "jpeg" | "webp" | "svg" | "tif" | "tiff" | "heic" | "heif" | "avif"
        | "gif" | "raw" | "dng" | "bmp" | "ico" | "psd" | "ai" | "sketch" | "icns" => {
            Kind::new(Image, "Image or design file", "—")
        }
        "mp4" | "mov" | "mkv" | "avi" | "webm" | "m4v" | "mpeg" | "mpg" | "mts" | "wmv" => {
            Kind::new(Video, "Video", "—")
        }
        "wav" | "mp3" | "flac" | "m4a" | "ogg" | "opus" | "aif" | "aiff" | "aac" | "alac"
        | "caf" => Kind::new(Audio, "Audio", "—"),
        "zip" | "jar" | "ipa" => Kind::new(Zip, "ZIP container", "application/zip"),
        "tar" => Kind::new(Tar, "TAR archive", "application/x-tar"),
        "gz" | "tgz" | "bz2" | "tbz" | "xz" | "txz" | "zst" | "tzst" => {
            Kind::new(Compressed, "Compressed data", "—")
        }
        "7z" | "rar" | "cpio" | "xar" => Kind::new(Archive, "Archive", "—"),
        "dmg" | "msi" | "pkg" | "iso" => Kind::new(Package, "Installer or disk image", "—"),
        "exe" | "dll" | "dylib" | "so" | "appimage" => {
            Kind::new(Executable, "Executable or library", "—")
        }
        "sqlite" | "sqlite3" | "db" | "duckdb" => Kind::new(Sqlite, "Database", "—"),
        "txt" | "md" | "rst" => Kind::new(Text, "Text", "text/plain"),
        "json" | "jsonl" => Kind::new(Text, "JSON text", "application/json"),
        "xml" => Kind::new(Text, "XML text", "application/xml"),
        "yaml" | "yml" => Kind::new(Text, "YAML text", "application/yaml"),
        "csv" => Kind::new(Text, "Delimited table", "text/csv"),
        _ => Kind::new(Binary, "Unknown binary or text", "application/octet-stream"),
    }
}

fn signature(bytes: &[u8], ext: &str) -> Option<Kind> {
    use Format::*;
    let k = Kind::new;
    let riff = |kind: &[u8]| bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(kind);
    let head = |magic: &[u8]| bytes.starts_with(magic);
    let kind = if head(b"%PDF-") {
        k(Pdf, "PDF document", "application/pdf")
    } else if head(b"\x89PNG\r\n\x1a\n") {
        k(Image, "PNG image", "image/png")
    } else if head(b"\xff\xd8\xff") {
        k(Image, "JPEG image", "image/jpeg")
    } else if head(b"GIF87a") || head(b"GIF89a") {
        k(Image, "GIF image", "image/gif")
    } else if riff(b"WEBP") {
        k(Image, "WebP image", "image/webp")
    } else if head(b"II*\0") || head(b"MM\0*") {
        k(Image, "TIFF-family image", "image/tiff")
    } else if head(b"8BPS") {
        k(Image, "Photoshop image", "image/vnd.adobe.photoshop")
    } else if bytes.get(4..8) == Some(b"ftyp") {
        match bytes.get(8..12)? {
            b"heic" | b"heix" | b"heif" | b"mif1" => k(Image, "HEIF image container", "image/heif"),
            b"avif" => k(Image, "AVIF image", "image/avif"),
            b"M4A " | b"M4B " => k(Audio, "MPEG-4 audio container", "audio/mp4"),
            _ => k(Video, "ISO media container", "video/mp4"),
        }
    } else if riff(b"WAVE") {
        k(Audio, "WAVE audio", "audio/wav")
    } else if riff(b"AVI ") || head(b"\x1a\x45\xdf\xa3") {
        k(Video, "Video container", "—")
    } else if head(b"fLaC") {
        k(Audio, "FLAC audio", "audio/flac")
    } else if head(b"ID3") {
        k(Audio, "ID3-tagged audio", "audio/mpeg")
    } else if head(b"FORM") && matches!(bytes.get(8..12), Some(b"AIFF" | b"AIFC")) {
        k(Audio, "AIFF audio", "audio/aiff")
    } else if head(b"OggS") {
        k(Audio, "Ogg media container", "application/ogg")
    } else if head(b"SQLite format 3\0") {
        k(Sqlite, "SQLite database", "application/vnd.sqlite3")
    } else if head(b"PK\x03\x04") || head(b"PK\x05\x06") || head(b"PK\x07\x08") {
        if office_zip(ext) {
            k(Office, "ZIP-based document container", "application/zip")
        } else {
            k(Zip, "ZIP container", "application/zip")
        }
    } else if bytes.get(257..262) == Some(b"ustar") {
        k(Tar, "TAR archive", "application/x-tar")
    } else if head(b"\x1f\x8b") {
        k(Compressed, "Gzip stream", "application/gzip")
    } else if head(b"BZh") {
        k(Compressed, "Bzip2 stream", "application/x-bzip2")
    } else if head(b"\xfd7zXZ\0") {
        k(Compressed, "XZ stream", "application/x-xz")
    } else if head(b"\x28\xb5\x2f\xfd") {
        k(Compressed, "Zstandard stream", "application/zstd")
    } else if head(b"7z\xbc\xaf\x27\x1c") {
        k(Archive, "7-Zip archive", "application/x-7z-compressed")
    } else if head(b"Rar!\x1a\x07") {
        k(Archive, "RAR archive", "application/vnd.rar")
    } else if head(b"xar!") {
        k(Package, "XAR package", "application/x-xar")
    } else if head(b"070701") || head(b"070702") || head(b"070707") {
        k(Archive, "CPIO archive", "application/x-cpio")
    } else if head(b"\x7fELF")
        || head(b"MZ")
        || matches!(
            bytes.get(..4),
            Some(
                [0xCF, 0xFA, 0xED, 0xFE]
                    | [0xCE, 0xFA, 0xED, 0xFE]
                    | [0xFE, 0xED, 0xFA, 0xCF]
                    | [0xFE, 0xED, 0xFA, 0xCE]
                    | [0xCA, 0xFE, 0xBA, 0xBE]
                    | [0xCA, 0xFE, 0xBA, 0xBF]
            )
        )
    {
        k(
            Executable,
            "Executable or bytecode signature",
            "application/octet-stream",
        )
    } else if head(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        k(
            Office,
            "OLE compound container",
            "application/x-ole-storage",
        )
    } else if head(b"{\\rtf") {
        k(Office, "Rich Text Format", "application/rtf")
    } else {
        return None;
    };
    Some(kind)
}

fn office_zip(ext: &str) -> bool {
    matches!(
        ext,
        "docx"
            | "dotx"
            | "xlsx"
            | "xlsb"
            | "pptx"
            | "odt"
            | "ods"
            | "odp"
            | "pages"
            | "numbers"
            | "key"
            | "epub"
    )
}

#[cfg(target_os = "macos")]
fn quick_extension(kind: Kind, ext: &str, verified: bool) -> Option<&'static str> {
    if !verified {
        return None;
    }
    const DOCS: &[&str] = &[
        "doc", "docx", "dotx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "pages",
        "numbers", "key", "rtf",
    ];
    match kind.mime {
        "application/pdf" => Some("pdf"),
        "image/png" => Some("png"),
        "image/jpeg" => Some("jpg"),
        "image/gif" => Some("gif"),
        "image/webp" => Some("webp"),
        "image/tiff" => Some("tiff"),
        "image/heif" => Some("heic"),
        "image/avif" => Some("avif"),
        "image/vnd.adobe.photoshop" => Some("psd"),
        "audio/wav" => Some("wav"),
        "audio/aiff" => Some("aiff"),
        "audio/flac" => Some("flac"),
        "application/rtf" => Some("rtf"),
        "application/zip" if kind.format == Format::Office => {
            DOCS.iter().copied().find(|&e| e == ext && office_zip(e))
        }
        "application/x-ole-storage" => DOCS
            .iter()
            .copied()
            .find(|&e| e == ext && matches!(e, "doc" | "xls" | "ppt")),
        _ => None,
    }
}

fn audio_properties(bytes: &[u8], rows: &mut Vec<(&'static str, String)>) {
    if bytes.get(8..16) == Some(b"WAVEfmt ") && bytes.len() >= 36 {
        let channels = u16::from_le_bytes([bytes[22], bytes[23]]);
        let sample_rate = u32::from_le_bytes(bytes[24..28].try_into().unwrap());
        let depth = u16::from_le_bytes([bytes[34], bytes[35]]);
        rows.push((
            "Audio",
            format!("{sample_rate} Hz · {channels} channels · {depth} bits"),
        ));
    } else if bytes.starts_with(b"fLaC") && bytes.len() >= 26 && bytes[4] & 0x7f == 0 {
        let fields = u64::from_be_bytes(bytes[18..26].try_into().unwrap());
        let sample_rate = fields >> 44;
        let channels = (fields >> 41 & 7) + 1;
        let depth = (fields >> 36 & 31) + 1;
        rows.push((
            "Audio",
            format!("{sample_rate} Hz · {channels} channels · {depth} bits"),
        ));
    }
}

#[cfg(target_os = "macos")]
fn inspect_bundle(index: &Index, path: &Path, result: &mut Inspection) {
    let plist_path = path.join("Contents/Info.plist");
    let Some(id) = index.find(&plist_path) else {
        return;
    };
    let read = || -> Result<plist::Value> {
        let fp = platform::capture(&plist_path)?;
        ensure!(
            fp.len <= 256 << 10 && duplicates::matches_scan(index, id, &fp),
            "Bundle metadata changed or exceeds the preview limit"
        );
        let file = platform::open_checked(&plist_path, &fp)?;
        let mut bytes = Vec::new();
        (&file).take((256 << 10) + 1).read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() <= 256 << 10,
            "Bundle metadata exceeds the preview limit"
        );
        ensure_current(&file, &plist_path, &fp)?;
        Ok(plist::Value::from_reader(std::io::Cursor::new(bytes))?)
    };
    match read() {
        Ok(plist) => {
            if let Some(fields) = plist.as_dictionary() {
                for (key, title) in [
                    ("CFBundleName", "Bundle name"),
                    ("CFBundleIdentifier", "Bundle identifier"),
                    ("CFBundleShortVersionString", "Version"),
                    ("CFBundleExecutable", "Executable name"),
                    ("LSMinimumSystemVersion", "Minimum macOS"),
                ] {
                    if let Some(value) = fields.get(key).and_then(plist::Value::as_string) {
                        result.details.push((title, clean(value, 180)));
                    }
                }
            }
        }
        Err(error) => result.notice = Some(format!("Bundle metadata unavailable. {error:#}")),
    }
}

fn image_preview(file: &mut File) -> Result<(image::RgbaImage, String)> {
    use image::ImageDecoder;
    file.seek(SeekFrom::Start(0))?;
    let mut reader = image::ImageReader::new(BufReader::new(file)).with_guessed_format()?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(8192);
    limits.max_image_height = Some(8192);
    limits.max_alloc = Some(80 << 20);
    reader.limits(limits);
    let decoder = reader.into_decoder()?;
    let (w, h) = decoder.dimensions();
    ensure!(
        u64::from(w) * u64::from(h) <= 20_000_000,
        "Image exceeds the local pixel limit"
    );
    let image = image::DynamicImage::from_decoder(decoder)?
        .thumbnail(1100, 750)
        .into_rgba8();
    Ok((image, format!("{w} × {h}")))
}

fn text_sample(bytes: &[u8], truncated: bool) -> Option<String> {
    let mut text = if let Some(body) = bytes
        .strip_prefix(b"\xff\xfe")
        .or_else(|| bytes.strip_prefix(b"\xfe\xff"))
    {
        let little = bytes[0] == 0xff;
        let words: Vec<_> = body
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| {
                if little {
                    u16::from_le_bytes(c)
                } else {
                    u16::from_be_bytes(c)
                }
            })
            .collect();
        String::from_utf16_lossy(&words)
    } else {
        let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
        match std::str::from_utf8(bytes) {
            Ok(text) => text.into(),
            Err(err) if truncated && err.error_len().is_none() => {
                std::str::from_utf8(&bytes[..err.valid_up_to()])
                    .ok()?
                    .into()
            }
            Err(_) => return None,
        }
    };
    if text
        .chars()
        .any(|c| c.is_control() && !matches!(c, '\r' | '\n' | '\t'))
    {
        return None;
    }
    text = clean(&text, PREFIX);
    if truncated {
        text.push_str("\n\n[Preview limited to the first 64 KiB]");
    }
    Some(text)
}

pub fn clean(value: &str, max: usize) -> String {
    value
        .chars()
        .take(max)
        .map(|c| match c {
            '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{200e}' | '\u{200f}' => '�',
            c if c.is_control() && !matches!(c, '\n' | '\t') => '�',
            c => c,
        })
        .collect()
}
