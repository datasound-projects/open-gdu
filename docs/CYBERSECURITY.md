# Cybersecurity on macOS

Open **Security Inbox** in the sidebar and choose **Investigate Now** to run the local Quick Scan. Unread findings appear first. Periodic monitoring is configured in Preferences. It checks visible processes, TCP and UDP sockets, startup configuration, security settings and priority files. For broader file inspection, run a GDU folder scan and then choose **Deep Scan**. The file view includes hashes, provenance, signature status and bounded ZIP member results. **Scan evidence** retains the detailed snapshot, scan options and report export.

**Enable Security Access** opens the single access review. Open-GDU uses the visibility macOS already grants. The panel can open Privacy & Security in System Settings and refresh the snapshot when you return. macOS controls the grant and may require reopening the app. Full Disk Access does not grant visibility into other apps’ private permission or activity records. The baseline UI reports Standard Access or Limited Access from observable results.

## What the collectors cover

| Surface | Local evidence |
| --- | --- |
| Files | GDU-indexed priority entries, selected running executables and startup targets. SHA-256, size, mode, owner, format signature, download quarantine attribute presence and offline Apple executable signature checks. |
| Archives | ZIP members on supported local filesystems, inspected in memory with input, expansion, member count and time budgets. Unsupported, encrypted and oversized data are reported as limited coverage. |
| Network | Numeric user-visible TCP and UDP sockets, listening state, local and peer endpoints, associated PID, observation times, interfaces, resolver addresses and proxy flags. |
| Applications | Process name, executable path when available, UID, parent, start time, CPU and resident memory. Socket links require the same PID, process start time, UID and executable path across collectors. |
| Persistence | Flat user and local LaunchAgent and LaunchDaemon directories, privileged helpers and selected shell and SSH configuration file presence. Launch configuration reads the executable reference and selected flags. SSH key contents stay unread. |
| System | SIP, Gatekeeper setting, FileVault, application firewall, XProtect bundle version and system extensions when the OS exposes them. |
| History | The last 24 manual scan summaries and a persistent Security Inbox. Full collector details are available for the current snapshot or an explicitly exported local JSON report. |

Disk measurement still uses the pinned upstream GDU. Cybersecurity reuses the current GDU tree where available and performs a few scoped, nonrecursive native lookups for system evidence. File reads check local filesystem type, path components, size and identity. Failed or outdated observations are kept separate from positive results. A path may change again after sampling, and socket and process collectors run at slightly different times.

## Detection and response

The ruleset version shown in the app identifies six exact SHA-256 indicators published by Microsoft and SentinelLabs, plus a separate informational match for the standard 68-byte EICAR test file. An exact threat digest establishes matched bytes. Execution and compromise require independent evidence. Hidden paths, unsigned code and ordinary encrypted connections are common. An invalid signature or a startup item referring to a temporary location merits a separate review.

The deterministic rules distinguish evidence, confidence, possible explanations and next steps. Launch file coverage is informed by MITRE ATT&CK [Launch Agent](https://attack.mitre.org/techniques/T1543/001/) and [Launch Daemon](https://attack.mitre.org/techniques/T1543/004/). Digest sources are [Microsoft Defender Research](https://www.microsoft.com/en-us/security/blog/2026/05/06/clickfix-campaign-uses-fake-macos-utilities-lures-deliver-infostealers/), [SentinelLabs](https://www.sentinelone.com/labs/resourceful-macos-malware-hides-in-named-fork/) and [EICAR](https://www.eicar.org/download-anti-malware-testfile/).

Inspect findings in the security page. Confirmed file matches and invalid signatures block ordinary Open, preview and assistant attachments for the rest of the app session. The warning also covers observed file identities and affected application bundles. Reveal in Finder rechecks the observed file identity. Export writes a new JSON file with owner-only mode in the verified local directory. A failed write can leave an incomplete report. Exports can contain paths and addresses, so choose a private destination.

Cybersecurity provides inspection and evidence export. Quarantine, process actions and network enforcement require separate enforcement capabilities outside this build. Storage removal uses the user-controlled Finder workflow.

## Security Inbox

**Intelligent Monitoring** is optional and defaults off. The app reacts to changes found in periodic macOS samples while it is open. The default cadence is 45 seconds. Storage work takes priority. Activity between samples can be missed. A first complete socket sample establishes a baseline. A new verified listener is informational. Direct findings can correlate with an observed process, a verified socket, a startup item and a static file check.

Each event keeps its first and last observation times, evidence, decisions and a bounded timeline. These are sample times. The application may not know when the underlying activity began. Marking an event read or dismissing it leaves the finding open. You can acknowledge the risk or mark a verified listener as expected. A materially changed observation can reopen the event. A previously disabled setting is marked verified only when an enabled result was collected after the last disabled observation. The timeline uses the time of each check separately from user decisions, including when a scan returns later.

Choose **Alerts and local history** to set retention to 7, 30 or 90 days, clear saved incidents, or request permission for native notifications. Alerts are off by default. When enabled, the highest-severity eligible event in a sample can notify you. Repeated observations are grouped and materially changed events are rate-limited. Notifications use generic wording and open the exact event if it is still retained. The menu bar monitor also opens the inbox and shows unread counts. [Apple User Notifications documentation](https://developer.apple.com/documentation/UserNotifications/UNUserNotificationCenter)

**Review with AI** uses the existing Assistant. Read the disclosure before sending. The review can request up to two distinct sections of the same approved evidence within one case. It cannot run scans, read raw local data, access general Assistant tools or make system changes. The assessment is stored locally with the incident when it completes against the current evidence. Monitoring, local correlation and the inbox work while the Assistant is disconnected.

The retained inbox stores structured observations and assessments. Raw paths, addresses, command output and file content stay in the current local collector snapshot. Permission grants for other apps and actual surveillance activity are unavailable. A current file can be shown in Finder only after its identity is rechecked.

## Technology and limits

- The macOS bundle is ad hoc signed. Endpoint Security event streams need Apple's restricted entitlement and a properly deployed client. Network blocking needs the appropriate signed Network Extension deployment and approval. Standard collectors require neither. [Endpoint Security entitlement](https://developer.apple.com/documentation/BundleResources/Entitlements/com.apple.developer.endpoint-security.client) · [Network Extension deployment](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment)
- Signature checks use the existing Security framework bindings with network access disabled and bundle resource validation omitted. The result covers the selected executable. Full bundle integrity, notarization, certificate revocation and per-file Gatekeeper verdicts are unavailable. [Apple static code validation flags](https://developer.apple.com/documentation/security/static-code-validation-flags)
- [YARA-X](https://github.com/VirusTotal/yara-x) is a maintained BSD-licensed pattern engine and needs a separate validated ruleset. It was evaluated as an option and is outside this build. [ClamAV](https://github.com/Cisco-Talos/clamav) would add a GPLv2 engine and signature distribution. [osquery](https://github.com/osquery/osquery) would substantially overlap with the native inventory. The existing macOS archive library, SHA-256 support and pinned plist parser cover the implemented scope.
- The indicators are bundled with the source and versioned with the app. They are a small, auditable list rather than a current antivirus feed. No external reputation lookups or unverified rule updates run. No activity captures attempt to access camera, microphone, screen, clipboard, keyboard or private system databases.
- Socket direction, traffic volume, external service reachability, privacy grants for other apps, login item activation, and full malware or CVE coverage remain unknown. The investigation page reports unavailable visibility separately from threat severity.

## Verification

See [validation and known limits](VALIDATION.md) for macOS test coverage, measured performance and the ChatGPT verification procedure.
