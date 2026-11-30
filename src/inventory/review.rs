use super::{read_manifest, valid_bundle_id};
use crate::{gdu::Scan, model::Id, platform};
use anyhow::{Context, Result, ensure};
use core_foundation::{
    base::{CFType, TCFType},
    data::CFData,
    dictionary::{CFDictionary, CFDictionaryRef},
    string::{CFString, CFStringRef},
    url::CFURL,
};
use security_framework::os::macos::code_signing::{Flags, SecStaticCode};
use std::{
    ffi::c_void,
    path::{Component, Path, PathBuf},
    ptr,
    sync::atomic::{AtomicBool, Ordering},
};

#[link(name = "Security", kind = "framework")]
unsafe extern "C" {
    fn SecCodeCopySigningInformation(
        code: *const c_void,
        flags: u32,
        information: *mut CFDictionaryRef,
    ) -> i32;
    static kSecCodeInfoIdentifier: CFStringRef;
    static kSecCodeInfoTeamIdentifier: CFStringRef;
    static kSecCodeInfoUnique: CFStringRef;
    static kSecCodeInfoEntitlementsDict: CFStringRef;
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) struct VerifiedBundle {
    path: PathBuf,
    identifier: String,
    team: Option<String>,
    digest: Vec<u8>,
}

impl VerifiedBundle {
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }

    pub(crate) fn identifier(&self) -> &str {
        &self.identifier
    }

    pub(crate) fn team(&self) -> Option<&str> {
        self.team.as_deref()
    }
}

pub fn standalone_location(path: &Path, home: Option<&Path>) -> bool {
    let path = platform::volume_alias(path);
    let parent = path.parent();
    path.extension()
        .is_some_and(|ext| ext.eq_ignore_ascii_case("app"))
        && (parent == Some(Path::new("/Applications"))
            || home.is_some_and(|home| parent == Some(home.join("Applications").as_path())))
}

pub(crate) fn content_allowed(path: &Path, bundle: &Path) -> bool {
    if path == bundle {
        return true;
    }
    let Ok(relative) = path.strip_prefix(bundle) else {
        return false;
    };
    relative.starts_with("Contents")
        && !platform::protected(relative)
        && !relative.components().any(|part| {
            matches!(part, Component::Normal(name) if name.to_str().is_none_or(|name| {
                ["Documents", "Projects", "Private", ".env"].iter()
                    .any(|reserved| name.eq_ignore_ascii_case(reserved))
                    || managed_service(name)
            }))
        })
}

fn managed_service(name: &str) -> bool {
    [
        "LaunchServices",
        "LoginItems",
        "LaunchAgents",
        "LaunchDaemons",
        "PrivilegedHelperTools",
        "SystemExtensions",
        "DriverExtensions",
    ]
    .iter()
    .any(|entry| name.eq_ignore_ascii_case(entry))
        || Path::new(name).extension().is_some_and(|ext| {
            ext.eq_ignore_ascii_case("systemextension") || ext.eq_ignore_ascii_case("kext")
        })
}

fn package_registered(path: &Path, cancel: &AtomicBool) -> Result<bool> {
    let path = platform::volume_alias(path)
        .to_str()
        .context("The app path cannot be represented as UTF-8")?;
    // The text form works under a read-only sandbox. The plist form can exit
    // successfully without reporting anything when writes are restricted.
    let output = crate::security::macos::run("/usr/sbin/pkgutil", &["--file-info", path], cancel)?;
    ensure!(
        output.status.success() && output.stderr.is_empty(),
        "Package receipt ownership could not be established"
    );
    receipt_claimed(std::str::from_utf8(&output.stdout)?, path)
}

fn receipt_claimed(output: &str, path: &str) -> Result<bool> {
    let mut lines = output.lines();
    ensure!(
        lines
            .next()
            .and_then(|line| line.strip_prefix("volume: "))
            .is_some_and(|volume| Path::new(volume).is_absolute())
            && lines.next().and_then(|line| line.strip_prefix("path: ")) == Some(path),
        "The package receipt response did not identify this item"
    );
    let mut extra = lines.filter(|line| !line.is_empty()).peekable();
    if extra.peek().is_none() {
        return Ok(false);
    }
    ensure!(
        extra.any(|line| line
            .strip_prefix("pkgid: ")
            .is_some_and(|id| !id.is_empty())),
        "Unexpected data in the package receipt response"
    );
    Ok(true)
}

pub(crate) fn inspect(
    scan: &Scan,
    id: Id,
    expected_identifier: Option<&str>,
    cancel: &AtomicBool,
) -> Result<VerifiedBundle> {
    ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
    let index = &scan.index;
    let root = index.get(id);
    let path = index.path(id);
    let home = dirs::home_dir();
    ensure!(
        root.folder
            && standalone_location(&path, home.as_deref())
            && !platform::cloud_location(&path),
        "Bundle removal is available for standalone apps in an Applications folder"
    );
    let manifest = read_manifest(&path).context("Could not verify the bundle manifest")?;
    let manifest = manifest
        .as_dictionary()
        .context("Bundle manifest is unavailable")?;
    let field = |key| manifest.get(key).and_then(plist::Value::as_string);
    let identifier = field("CFBundleIdentifier").context("Bundle identifier is unavailable")?;
    ensure!(
        valid_bundle_id(identifier) && !identifier.to_ascii_lowercase().starts_with("com.apple."),
        "System applications and unverifiable identifiers are protected"
    );
    ensure!(
        expected_identifier.is_none_or(|expected| expected == identifier)
            && field("CFBundlePackageType") == Some("APPL"),
        "The bundle identifier or package type changed"
    );
    let executable = field("CFBundleExecutable")
        .filter(|name| {
            let mut parts = Path::new(name).components();
            matches!(parts.next(), Some(Component::Normal(_))) && parts.next().is_none()
        })
        .context("A standalone app must have an identified executable")?;
    let executable = path.join("Contents/MacOS").join(executable);
    ensure!(
        index.find(&executable).is_some(),
        "The current scan must cover the application executable"
    );
    ensure!(
        !manifest.contains_key("SMPrivilegedExecutables") && !manifest.contains_key("SMLoginItem"),
        "This app declares managed services. Follow the vendor’s uninstallation instructions."
    );
    // Traverse only the existing GDU interval. The ordinary Finder review
    // independently checks every descendant and current directory entry count.
    ensure!(
        root.end.saturating_sub(id) <= 24_000,
        "The bundle exceeds the safe review size limit"
    );
    ensure!(
        root.a.apparent <= 4 << 30,
        "The bundle exceeds the signature inspection size limit"
    );
    for child in id + 1..root.end {
        if child.is_multiple_of(1024) {
            ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
        }
        let name = &index.get(child).a.name;
        ensure!(
            !managed_service(name),
            "This app contains background services or extensions. Follow the vendor’s uninstallation instructions."
        );
    }
    for relative in [
        format!("Library/LaunchAgents/{identifier}.plist"),
        format!("Library/LaunchDaemons/{identifier}.plist"),
        format!("Library/PrivilegedHelperTools/{identifier}"),
    ] {
        for folder in std::iter::once(Path::new("/")).chain(home.as_deref()) {
            match folder.join(&relative).symlink_metadata() {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(error) => {
                    return Err(error).context("A service location could not be reviewed");
                }
                Ok(_) => anyhow::bail!(
                    "A matching service exists outside the bundle. Follow the vendor’s uninstallation instructions."
                ),
            }
        }
    }
    ensure!(
        !package_registered(&path, cancel)?
            && !package_registered(&path.join("Contents/Info.plist"), cancel)?
            && !package_registered(&executable, cancel)?,
        "A package receipt claims this app. Follow the vendor’s uninstallation instructions."
    );
    ensure!(
        objc2::rc::autoreleasepool(|_| {
            objc2_app_kit::NSRunningApplication::runningApplicationsWithBundleIdentifier(
                &objc2_foundation::NSString::from_str(identifier),
            )
            .is_empty()
        }),
        "Quit the application yourself before preparing removal"
    );
    let url = CFURL::from_path(&path, true).context("Invalid application location")?;
    let code = SecStaticCode::from_path(&url, Flags::NONE)?;
    code.check_validity(
        Flags::STRICT_VALIDATE | Flags::CHECK_ALL_ARCHITECTURES | Flags::NO_NETWORK_ACCESS,
        &"always".parse()?,
    )
    .context("The application signature or sealed resources could not be verified")?;
    ensure!(!cancel.load(Ordering::Relaxed), "Cancelled");
    let mut dictionary = ptr::null();
    // kSecCSSigningInformation requests native signing fields for the verified code.
    let status = unsafe {
        SecCodeCopySigningInformation(code.as_concrete_TypeRef().cast(), 1 << 1, &mut dictionary)
    };
    ensure!(
        status == 0 && !dictionary.is_null(),
        "Signing information is unavailable"
    );
    let dictionary =
        unsafe { CFDictionary::<CFString, CFType>::wrap_under_create_rule(dictionary) };
    let entitlements_key = unsafe { CFString::wrap_under_get_rule(kSecCodeInfoEntitlementsDict) };
    if let Some(entitlements) = dictionary
        .find(&entitlements_key)
        .and_then(|value| value.downcast::<CFDictionary>())
    {
        for key in [
            "com.apple.developer.system-extension.install",
            "com.apple.developer.networking.networkextension",
            "com.apple.developer.driverkit",
        ] {
            ensure!(
                !entitlements.contains_key(&CFString::new(key).as_CFTypeRef()),
                "This capability requires vendor-managed uninstallation"
            );
        }
    }
    let string = |key: CFStringRef| {
        let key = unsafe { CFString::wrap_under_get_rule(key) };
        dictionary
            .find(&key)?
            .downcast::<CFString>()
            .map(|value| value.to_string())
    };
    let signed_id = string(unsafe { kSecCodeInfoIdentifier });
    ensure!(
        signed_id.as_deref() == Some(identifier),
        "The signing identifier does not match the bundle"
    );
    let key = unsafe { CFString::wrap_under_get_rule(kSecCodeInfoUnique) };
    let digest = dictionary
        .find(&key)
        .and_then(|value| value.downcast::<CFData>())
        .context("The bundle has no verified signing digest")?
        .bytes()
        .to_vec();
    Ok(VerifiedBundle {
        path,
        identifier: identifier.to_owned(),
        team: string(unsafe { kSecCodeInfoTeamIdentifier }),
        digest,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn app_removal_preserves_user_content_and_managed_services() {
        let app = Path::new("/Applications/Fixture.app");
        assert!(content_allowed(
            &app.join("Contents/Resources/file.png"),
            app
        ));
        for protected in [
            "Contents/documents/notes.txt",
            "Contents/private",
            "Contents/Helpers/helper.KEXT",
            "Contents/loginitems",
        ] {
            assert!(!content_allowed(&app.join(protected), app));
        }
    }

    #[test]
    fn receipt_requires_an_exact_path_and_a_recognised_response() {
        let path = "/Applications/Fixture App.app";
        let unclaimed = format!("volume: /\npath: {path}\n");
        assert!(!receipt_claimed(&unclaimed, path).unwrap());
        assert!(
            receipt_claimed(&format!("{unclaimed}pkgid: org.example.fixture\n"), path).unwrap()
        );
        assert!(receipt_claimed("", path).is_err());
        assert!(receipt_claimed(&unclaimed, "/Applications/Other.app").is_err());
        assert!(receipt_claimed(&format!("{unclaimed}warning: interrupted\n"), path).is_err());
    }
}
