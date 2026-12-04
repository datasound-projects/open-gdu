# AI Assistant on macOS

Choose **Connect AI** during setup, in **Preferences → Permissions and AI connection**, or from **AI Assistant** in the upper-right corner. Complete browser sign-in and approve ChatGPT plan usage. The dot beside the assistant shows the connection status. Open the model menu to choose a model, set reasoning or refresh the list. **ChatGPT** manages accounts and usage. **Chats** lets you start or revisit a conversation.

The assistant reconnects to the last active account when you reopen the app. Open-GDU keeps each account’s credentials in the local macOS Keychain for up to 60 days from sign-in. OpenAI gives each refresh token 30 days from issuance or renewal. After that much inactivity, sign in again. **Disconnect** clears the remembered connection. Upgrading from a version that kept tokens in memory requires one browser sign-in. [OpenAI token lifetimes](https://developers.openai.com/siwc/token-sharing-open-source/token-reference)

Open-GDU accesses its login Keychain entries silently. If macOS locks the Keychain or an update loses access to an older entry, you can continue scanning. To use AI again, unlock the Keychain in macOS or choose **Connect AI** and sign in through the browser.

## Investigate storage

- Scan a location and ask a question such as “Find files over 2 GiB modified more than six months ago” or “What changed since my last scan?”
- Choose **Questions** for ready-to-send prompts about storage, cleanup, models, development resources and security. A template sends only its question at first. Review each subsequent action and the evidence it produces.
- Open **Context** beside the prompt to choose whether to include the scan summary, conversation history, and Open-GDU tools. A question alone has a **Send to ChatGPT** button. When it includes local information or history, choose **Review before sending**, inspect the shared information if needed, then choose **Send to OpenAI**.
- When ChatGPT proposes a step, check the local scope and choose **Run locally**. Inspect the measurements or keep them local. **Review result for ChatGPT** identifies the information included in the follow-up. Approving it lets ChatGPT continue the investigation.
- Open an attachment or result card to navigate to verified entries, preview supported files or reveal them in Finder. **Add to manual selection** adds proposed items to Explore. **Add to Cleanup Basket** queues a proposal for a separate review. The basket tool exposes redacted states and allocation estimates. Removal still requires an explicit confirmation in Cleanup.
- To start or cancel a scan, ask for that operation and review the exact scope in the app. A directory scan requires an indexed folder reference or a folder you choose in the picker.
- In Explore, right-click an item for **Ask AI**, or select several and choose **Analyse selected items**. Open the attachment panel to review metadata and optionally include names or paths. You can preview a supported text excerpt, edit it and explicitly include it.

The tools can inspect scan status and coverage, query the full index, page through directories, read categories and metadata, preview bounded text, start duplicate verification, compare equivalent saved scans, estimate allocated bytes for candidate files and propose a manual selection. Search returns the largest matching page and the exact match count. Refine the search to go beyond the first 252 items. Comparisons require a compatible, complete local snapshot. The GDU engine reports progress during scans and makes the structured index available after export. The assistant labels older results and waits for the new index.

Starting in v0.3.0, ask “What grew since my last scan?”, “What storage is associated with this app?” or “Which developer and AI resources are largest?” The assistant can compare compatible snapshots, investigate indexed application footprints and potential leftovers, and read aggregated workspace evidence. It can include the read-only Docker summary after you request it in **Explore → Developer & AI**. The two approvals still apply. The tool results omit local names and paths by default and link to indexed entries in the app. [Storage intelligence and measurement limits](STORAGE-INTELLIGENCE.md)

## Investigate security

In Cybersecurity, choose **Investigate with AI** from a finding or ask the assistant to run a Quick Scan. The same two approvals apply to the local scan and its result. The security tools share bounded counts, coverage and redacted findings. Paths, process names, network addresses, raw output and samples stay local. Open the finding in Cybersecurity for the underlying evidence.

## Privacy and limits

- Every local tool needs approval. Every submission that includes local context, earlier turns or tool results opens a sharing review. **Inspect shared information** shows the user data covered by that approval.
- File names and paths are off by default. Protected locations, hidden paths, cloud placeholders and common credential filenames are restricted. Text previews use a checked local read of at most 8 KiB and redact common credential patterns. Review edited excerpts before sharing.
- The assistant has no shell, file mutation, uninstall or cleanup execution tools. Proposed selection is advisory. The app’s independent Finder review and verification still apply before the user removes anything. Allocated bytes are an upper bound, and actual reclaimable space is often unknown because of shared blocks, snapshots or Trash.
- References originate in the current GDU index. A rescan invalidates old references. The app verifies a referenced path before performing an item action. Content and model output are treated as untrusted data.
- Each investigation can make up to five approved tool calls. Results are paginated and sent in bounded requests. Chat history and **Tool activity** stay in memory for the current app session. The activity log records tool names, times and outcomes without arguments or file data.
- Open-GDU stores only account registration details in a private local file. Keychain stores access, rotating refresh and ID tokens under the verified registration on this Mac. The app checks for expiry at startup, while the session is open, and before sending a request. External inference sends the content you approve under the connected account. Turn off **Use Open-GDU tools** for a regular chat.

## Integration

Open-GDU uses the [Sign in with ChatGPT registration flow](https://developers.openai.com/siwc/token-sharing-open-source/sign-in) with a loopback callback, PKCE, signed OpenID Connect identity and account-specific token renewal. The worker starts when the assistant opens. [Model discovery and streamed inference](https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference) go through the official OAuth-authorized Responses API. It uses namespaced client functions, `store: false`, `stream: true` and an explicitly reviewed input array with the relevant function results. Hosted tools and Codex app-server are unnecessary for this integration. [ChatGPT plan preview limits](https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations)

Open-GDU hosts the MCP tools inside the app. Its private in-process transport uses MCP initialization, tool discovery, tool calls and structured results. The same catalog provides the schemas for the assistant’s provider requests. It opens no listener and uses no extra credentials. Approval is required before dispatch to the deterministic backend and again before local evidence is shared. [MCP tools specification](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)

Plan entitlements, models, reasoning levels and usage depend on OpenAI. The **ChatGPT** menu shows the provider’s reported token counts for the last completed response. Excerpt sharing supports common UTF-8 text and source formats. Binary file content can be discussed using GDU metadata. See [validation and known limits](VALIDATION.md) for the tested workflows.
