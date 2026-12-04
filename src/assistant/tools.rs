use super::context::{self, MAX_ITEMS, Selection};
use anyhow::{Context, Result, bail, ensure};
use open_gdu::{
    analytics::Filter,
    gdu::Scan,
    model::{CATEGORIES, GDU_CATEGORIES, Id},
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::sync::{
    Arc, LazyLock, Weak,
    atomic::{AtomicU64, Ordering},
};

pub const MAX_ROUNDS: usize = 5;
pub const PAGE: usize = 12;
const MAX_OFFSET: usize = 240;
const NAMESPACE: &str = "storage";
static NEXT_REFERENCE: AtomicU64 = AtomicU64::new(1);

#[derive(Clone, Default)]
pub struct References {
    scan: Weak<Scan>,
    entries: Vec<(String, Id)>,
}

impl References {
    pub fn selected(selection: &Selection) -> Self {
        Self {
            scan: Arc::downgrade(&selection.scan),
            entries: selection
                .items
                .iter()
                .enumerate()
                .map(|(i, &id)| (format!("item:{}", i + 1), id))
                .collect(),
        }
    }

    pub fn add(&mut self, scan: &Arc<Scan>, ids: &[Id]) -> Vec<(String, Id)> {
        if !self.is_current(scan) {
            *self = Self {
                scan: Arc::downgrade(scan),
                entries: Vec::new(),
            };
        }
        ids.iter()
            .filter_map(|&id| {
                scan.index.nodes.get(id as usize)?;
                if let Some((label, _)) = self.entries.iter().find(|(_, value)| *value == id) {
                    return Some((label.clone(), id));
                }
                if self.entries.len() >= MAX_ITEMS + MAX_ROUNDS * PAGE {
                    return None;
                }
                // References are scoped to the request and scan. No raw index IDs or paths
                // from the model are accepted, even if they describe real entries.
                let label = format!("result:{}", NEXT_REFERENCE.fetch_add(1, Ordering::Relaxed));
                self.entries.push((label.clone(), id));
                Some((label, id))
            })
            .collect()
    }

    pub fn is_current(&self, scan: &Arc<Scan>) -> bool {
        self.scan.ptr_eq(&Arc::downgrade(scan))
    }

    pub fn resolve(&self, scan: &Arc<Scan>, reference: &str) -> Result<Id> {
        ensure!(
            self.is_current(scan),
            "References are only available for the current scan."
        );
        self.entries
            .iter()
            .find(|(name, _)| name == reference)
            .map(|(_, id)| *id)
            .context("Use an item reference returned by this conversation.")
    }

    pub fn resolve_list(&self, scan: &Arc<Scan>, references: &[String]) -> Result<Vec<Id>> {
        ensure!(
            (1..=MAX_ITEMS).contains(&references.len()),
            "Select between 1 and 12 references."
        );
        let mut ids = references
            .iter()
            .map(|name| self.resolve(scan, name))
            .collect::<Result<Vec<_>>>()?;
        ids.sort_unstable();
        ids.dedup();
        Ok(ids)
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Search {
    pub name: Option<String>,
    pub category: Option<String>,
    pub gdu_category: Option<String>,
    pub extension: Option<String>,
    pub directory: Option<String>,
    pub kind: Option<Kind>,
    pub min_mib: Option<u64>,
    pub min_age_days: Option<u64>,
    pub offset: Option<usize>,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Files,
    Folders,
}

impl Search {
    pub fn filter(&self, scan: &Arc<Scan>, refs: &References) -> Result<Filter> {
        let query = self.name.as_deref().unwrap_or_default().trim();
        let extension = self
            .extension
            .as_deref()
            .unwrap_or_default()
            .trim()
            .trim_start_matches('.');
        ensure!(
            query.len() <= 180
                && !query.contains(['/', '\\', '\0'])
                && !query.chars().any(char::is_control),
            "Search by a name or use a verified directory reference to restrict the location."
        );
        ensure!(
            extension.len() <= 24
                && extension
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')),
            "An extension must be a single file format."
        );
        let category = self
            .category
            .as_ref()
            .map(|name| {
                CATEGORIES
                    .iter()
                    .position(|value| value.eq_ignore_ascii_case(name))
                    .map(|i| i as u16)
                    .context("Use one of the storage categories returned by Open-GDU.")
            })
            .transpose()?;
        let native_category = self
            .gdu_category
            .as_ref()
            .map(|name| {
                GDU_CATEGORIES
                    .iter()
                    .map(|pair| pair.0)
                    .find(|value| value == name)
                    .context("Use one of the seven GDU cleanup category identifiers.")
            })
            .transpose()?;
        let parent = self
            .directory
            .as_deref()
            .map(|reference| directory(scan, refs, reference))
            .transpose()?;
        let min_mib = self.min_mib.unwrap_or_default();
        ensure!(
            min_mib <= u64::MAX >> 20,
            "The size filter is outside the supported range."
        );
        let min_days = self.min_age_days.unwrap_or_default();
        ensure!(
            min_days <= 100_000,
            "The age filter is outside the supported range."
        );
        Ok(Filter {
            parent,
            global: true,
            within_folder: parent.is_some(),
            query: query.into(),
            category,
            native_category,
            extension: extension.into(),
            min_mib,
            min_days,
            kind: match self.kind {
                None => 0,
                Some(Kind::Files) => 1,
                Some(Kind::Folders) => 2,
            },
            ..Filter::default()
        })
    }
}

pub fn offset(value: Option<usize>) -> Result<usize> {
    let value = value.unwrap_or(0);
    ensure!(
        value <= MAX_OFFSET,
        "Refine the search to continue beyond the first 252 items."
    );
    Ok(value)
}

pub fn next_offset(start: usize, total: usize) -> Option<usize> {
    let next = start + PAGE;
    (next < total && next <= MAX_OFFSET).then_some(next)
}

pub fn directory(scan: &Arc<Scan>, refs: &References, label: &str) -> Result<Id> {
    let id = refs.resolve(scan, label)?;
    let node = scan.index.get(id);
    ensure!(
        node.folder && !node.unsafe_name && !node.a.notreg,
        "Use an indexed regular directory."
    );
    Ok(id)
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    System,
    ChooseFolder,
    Directory,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScanArgs {
    pub scope: Scope,
    pub directory: Option<String>,
}

impl ScanArgs {
    pub fn directory(&self) -> Result<&str> {
        self.directory
            .as_deref()
            .context("Choose an indexed directory reference.")
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DirectoryArgs {
    pub item: String,
    pub offset: Option<usize>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PageArgs {
    pub offset: Option<usize>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemArgs {
    pub item: String,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ItemsArgs {
    pub items: Vec<String>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityScanArgs {
    pub mode: SecurityMode,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityMode {
    Quick,
    Deep,
}

impl SecurityMode {
    pub fn local(self) -> open_gdu::security::Mode {
        match self {
            Self::Quick => open_gdu::security::Mode::Quick,
            Self::Deep => open_gdu::security::Mode::Deep,
        }
    }
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityFindingArgs {
    pub snapshot: u64,
    pub number: usize,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SecurityNetworkArgs {
    pub port: Option<u16>,
    pub offset: Option<usize>,
}

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApplicationStorageArgs {
    pub name: String,
}

impl ApplicationStorageArgs {
    pub fn name(&self) -> Result<&str> {
        let name = self.name.trim();
        ensure!(
            !name.is_empty() && name.len() <= 120 && !name.chars().any(char::is_control),
            "Supply a short application name or bundle identifier."
        );
        Ok(name)
    }
}

macro_rules! tool_list {
    ($($variant:ident $(($arg:ty))? => $name:literal, $label:literal, $description:literal, $schema:ident;)+) => {
        #[derive(Clone)]
        pub enum Tool { $($variant $(($arg))?,)+ }

        impl Tool {
            pub fn name(&self) -> &'static str {
                match self { $(Self::$variant $( (tool_list!(@discard $arg)) )? => $name,)+ }
            }

            pub fn title(&self) -> &'static str {
                match self { $(Self::$variant $( (tool_list!(@discard $arg)) )? => $label,)+ }
            }

            pub(super) fn decode(name: &str, arguments: &str) -> Result<Self> {
                ensure!(arguments.trim_start().starts_with('{'), "Tool arguments must be a JSON object.");
                match name {
                    $($name => tool_list!(@decode arguments, $variant $(, $arg)?),)+
                    _ => bail!("The response requested an unavailable Open-GDU function."),
                }
            }
        }

        static CATALOG: LazyLock<Value> = LazyLock::new(|| {
            json!([$(descriptor($name, $description, $schema()),)+])
        });
    };
    (@discard $typ:ty) => { _ };
    (@decode $args:ident, $variant:ident, $typ:ty) => {
        serde_json::from_str::<$typ>($args).map(Tool::$variant).map_err(|_| anyhow::anyhow!("The assistant supplied invalid tool arguments."))
    };
    (@decode $args:ident, $variant:ident) => {{
        ensure!(serde_json::from_str::<Value>($args).is_ok_and(|v| v.as_object().is_some_and(|v| v.is_empty())), "This tool accepts no arguments.");
        Ok(Tool::$variant)
    }};
}

tool_list! {
    StartScan(ScanArgs) => "start_scan", "Start a GDU scan", "When the user requests a scan, propose a read-only system scan, folder picker or targeted scan of an existing directory reference.", scope;
    Status => "get_scan_status", "Check scan progress", "Read current scan progress, coverage and available result state. Running scans provide progress only.", empty;
    CancelScan => "cancel_scan", "Cancel current scan", "Propose cancelling an active scan when the user requests cancellation.", empty;
    Summary => "get_scan_summary", "Summarise the current scan", "Get measured totals, scan date, coverage and largest observed storage consumers.", empty;
    Search(Search) => "search_files", "Search this scan", "Find indexed items by name, category, format, allocated size or modification age. Paginated in largest-first order.", search;
    Largest(Search) => "get_largest_items", "Find largest items", "List the largest indexed items with optional constraints. Directory sizes include descendants.", search;
    Directory(DirectoryArgs) => "inspect_directory", "Inspect directory", "List immediate indexed children by directory reference. Use offset to page through the original GDU order.", directory_args;
    Metadata(ItemsArgs) => "get_file_metadata", "Read indexed item details", "Get properties for up to 12 verified file or directory references already provided by Open-GDU.", items;
    Content(ItemArgs) => "inspect_file_content", "Preview a text excerpt", "Offer a local, bounded text preview of one previously referenced regular file. Get consent before sharing the excerpt.", item;
    Categories => "get_storage_categories", "Read storage categories", "Get measured category allocation and the GDU cleanup category identifiers.", empty;
    Duplicates(PageArgs) => "find_duplicates", "Check verified duplicates", "Read a page of verified groups within the current scan, or propose starting content verification if no report exists.", page;
    Compare => "compare_scans", "Compare saved scans", "Compare the latest compatible GDU snapshots, explain allocation changes and report daily, weekly and monthly trends and volume forecasts when supported.", empty;
    ApplicationStorage(ApplicationStorageArgs) => "get_application_storage", "Read application storage", "Read measured application bundle bytes and separately labelled bundle-identifier associations. Look for matching possible leftovers from comparable saved scans.", application_storage;
    Workspaces => "get_development_storage", "Read developer and AI storage", "Group scanned developer, container and AI resources by ecosystem. Returns measured allocation and bounded references for review. It cannot clean or contact runtimes.", empty;
    Models => "get_model_storage", "Read indexed model storage", "List observed model formats and measured local model allocation by provider. File formats do not establish licensing or runtime activity.", empty;
    Estimate(ItemsArgs) => "estimate_recoverable_space", "Estimate review impact", "Estimate the allocated size upper bound of referenced reviewable files. This is neither a reclaim guarantee nor eligibility for removal.", items;
    Plan => "generate_cleanup_plan", "Find cleanup review candidates", "Find regenerable file review candidates from GDU cleanup classifications. User must assess context before any manual cleanup.", empty;
    Basket(PageArgs) => "get_cleanup_basket", "Inspect cleanup basket", "Read current basket states, redacted blocking reasons, recent removal results and estimated allocation. No filesystem changes or removal authorization.", page;
    Propose(ItemsArgs) => "propose_selection", "Propose files for review", "Show an advisory list. Only the user can add those items to their selection or Cleanup Basket. The proposal never changes either.", items;
    Navigate(ItemArgs) => "navigate_to_item", "Show item in Explore", "Offer to navigate to a verified file or folder reference.", item;
    Filters(Search) => "apply_view_filters", "Show filtered items in Explore", "Offer to apply storage filters in Explore. This doesn't select or change files.", search;
    StartSecurity(SecurityScanArgs) => "start_security_scan", "Start local security scan", "Propose a bounded read-only macOS security snapshot when the user explicitly requests it. Wait for a separate completed result.", security_mode;
    CancelSecurity => "cancel_security_scan", "Cancel security scan", "Request cancellation of an active manual security scan when the user asks.", empty;
    SecuritySummary => "get_security_summary", "Read security summary", "Get local redacted security snapshot counts, coverage limits and findings. No file paths or process names.", empty;
    SecurityFinding(SecurityFindingArgs) => "inspect_security_finding", "Inspect security finding", "Explain one evidence-backed finding from an exact recent snapshot and finding number.", security_finding;
    SecurityNetwork(SecurityNetworkArgs) => "get_security_network", "Read observed socket details", "Page through redacted socket observations with optional local port filtering. Addresses, process names and payloads stay local.", security_network;
    SecurityHistory => "compare_security_scans", "Compare security summaries", "Read bounded chronological summaries of local security scans.", empty;
    ShowSecurity => "show_cybersecurity", "Open Cybersecurity", "Show the Cybersecurity page for the user to review local evidence.", empty;
}

fn descriptor(name: &str, description: &str, properties: Value) -> Value {
    let required: Vec<_> = properties
        .as_object()
        .expect("schema object")
        .keys()
        .collect();
    json!({
        "name": name, "description": description,
        "inputSchema": {"type": "object", "properties": properties, "required": required, "additionalProperties": false}
    })
}
fn empty() -> Value {
    json!({})
}
fn application_storage() -> Value {
    json!({"name":{"type":"string"}})
}
fn security_mode() -> Value {
    json!({"mode":{"type":"string","enum":["quick","deep"]}})
}
fn security_finding() -> Value {
    json!({"snapshot":{"type":"integer"},"number":{"type":"integer"}})
}
fn security_network() -> Value {
    json!({"port":{"type":["integer","null"]},"offset":{"type":["integer","null"]}})
}
fn scope() -> Value {
    json!({"scope": {"type":"string","enum":["system","choose_folder","directory"]},"directory":{"type":["string","null"]}})
}
fn page() -> Value {
    json!({"offset":{"type":["integer","null"]}})
}
fn item() -> Value {
    json!({"item":{"type":"string"}})
}
fn items() -> Value {
    json!({"items":{"type":"array","items":{"type":"string"}}})
}
fn directory_args() -> Value {
    json!({"item":{"type":"string"}, "offset":{"type":["integer","null"]}})
}
fn search() -> Value {
    json!({
        "name":{"type":["string","null"]}, "category":{"type":["string","null"]},
        "gdu_category":{"type":["string","null"]}, "extension":{"type":["string","null"]},
        "directory":{"type":["string","null"]}, "kind":{"type":["string","null"],"enum":["files","folders",null]},
        "min_mib":{"type":["integer","null"]},"min_age_days":{"type":["integer","null"]},
        "offset":{"type":["integer","null"]}
    })
}

pub(super) fn catalog() -> &'static Value {
    &CATALOG
}

pub fn declarations() -> &'static Value {
    static DECLARATIONS: LazyLock<Value> = LazyLock::new(|| {
        let list = super::mcp::list_tools();
        let functions: Vec<_> = list["tools"]
            .as_array()
            .expect("MCP tool list")
            .iter()
            .map(|tool| {
                json!({
                    "type": "function", "name": tool["name"], "description": tool["description"],
                    "strict": true, "parameters": tool["inputSchema"]
                })
            })
            .collect();
        json!([{
            "type": "namespace", "name": NAMESPACE,
            "description": "Local Open-GDU tools. Every operation and subsequent disclosure is approved in the app.",
            "tools": functions
        }])
    });
    &DECLARATIONS
}

#[cfg(test)]
#[test]
fn storage_intelligence_tools_reject_mutation_and_unbounded_arguments() {
    assert!(Tool::decode("get_development_storage", r#"{}"#).is_ok());
    assert!(Tool::decode("get_development_storage", r#"{"prune":true}"#).is_err());
    assert!(Tool::decode("get_application_storage", r#"{"name":"Test","path":"/"}"#).is_err());
    assert!(Tool::decode("uninstall_application", r#"{"name":"Test"}"#).is_err());
    let Tool::ApplicationStorage(args) =
        Tool::decode("get_application_storage", r#"{"name":"\t"}"#).unwrap()
    else {
        panic!("Unexpected tool");
    };
    assert!(args.name().is_err());
}

#[cfg(test)]
#[test]
fn security_tools_accept_only_their_read_only_argument_shapes() {
    assert!(matches!(
        Tool::decode("start_security_scan", r#"{"mode":"quick"}"#).unwrap(),
        Tool::StartSecurity(SecurityScanArgs {
            mode: SecurityMode::Quick
        }),
    ));
    assert!(Tool::decode("start_security_scan", r#"{"mode":"monitoring"}"#).is_err());
    assert!(Tool::decode("start_security_scan", r#"{"mode":"deep","path":"/"}"#).is_err());
    assert!(Tool::decode("get_security_network", r#"{"port":65536,"offset":0}"#).is_err());
    assert!(Tool::decode("inspect_security_finding", r#"{"snapshot":1,"number":-1}"#).is_err());
    assert!(Tool::decode("quarantine_file", r#"{}"#).is_err());
    assert!(Tool::decode("block_socket", r#"{}"#).is_err());
}

pub struct Call {
    pub id: String,
    pub tool: Tool,
}

pub struct ToolReply {
    pub call: Call,
    pub replay: Vec<Value>,
}

pub fn completed_reply(output: &Value) -> Result<Option<Box<ToolReply>>> {
    let Some(items) = output.as_array() else {
        return Ok(None);
    };
    let mut call = None;
    let mut replay = Vec::new();
    for item in items {
        match item["type"].as_str() {
            Some("function_call") => {
                ensure!(
                    call.is_none(),
                    "More than one function was requested. Ask for one step at a time."
                );
                ensure!(
                    item["namespace"].is_null() || item["namespace"] == NAMESPACE,
                    "The response requested an unknown function namespace."
                );
                ensure!(
                    item["status"].is_null() || item["status"] == "completed",
                    "The function request was interrupted."
                );
                let id = super::call_id(item)
                    .context("The response did not identify the function call.")?;
                let name = item["name"]
                    .as_str()
                    .context("The response did not name a function.")?;
                let arguments = item["arguments"]
                    .as_str()
                    .filter(|args| args.len() <= 4096)
                    .context("The function arguments exceeded the local limit.")?;
                let request = json!({
                    "jsonrpc": "2.0", "id": id, "method": "tools/call",
                    "params": {"name": name.strip_prefix("storage.").unwrap_or(name),
                               "arguments": serde_json::from_str::<Value>(arguments)
                                   .context("The assistant supplied invalid tool arguments.")?}
                });
                let tool = super::mcp::propose(&request)?;
                call = Some(Call {
                    id: id.into(),
                    tool,
                });
                replay.push(item.clone());
            }
            Some("message") if item["role"] == "assistant" => replay.push(item.clone()),
            Some("reasoning") if item["encrypted_content"].is_string() => replay.push(item.clone()),
            _ => {}
        }
    }
    Ok(call.map(|call| Box::new(ToolReply { call, replay })))
}

pub fn attach_output(body: &Value, reply: &ToolReply, output: &Value) -> Result<Value> {
    let mut next = body.clone();
    let input = next["input"]
        .as_array_mut()
        .context("Missing conversation input.")?;
    input.extend(reply.replay.iter().cloned());
    input.push(json!({"type":"function_call_output", "call_id":reply.call.id, "output":output.to_string()}));
    ensure!(
        serde_json::to_vec(&next)?.len() <= 100 << 10,
        "This investigation reached its context limit. Start a new question."
    );
    Ok(next)
}

pub fn can_read_path(scan: &Scan, id: Id, settings: &open_gdu::model::Settings) -> bool {
    let node = scan.index.get(id);
    !node.a.notreg
        && !node.unsafe_name
        && !node.a.read_error
        && !context::protected(&scan.index.path(id), settings)
        && !context::protected(&scan.index.path(id), &scan.settings)
}

pub fn reviewable_file(scan: &Scan, id: Id, settings: &open_gdu::model::Settings) -> bool {
    open_gdu::operations::restriction(scan, id, settings).is_ok()
        && can_read_path(scan, id, settings)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_advertised_tool_decodes_its_own_schema_and_rejects_extra_arguments() {
        let mut names = std::collections::HashSet::new();
        for tool in declarations()[0]["tools"].as_array().unwrap() {
            let name = tool["name"].as_str().unwrap();
            assert!(names.insert(name), "duplicate declaration: {name}");
            let schema = &tool["parameters"];
            let mut args = json!({});
            for key in schema["required"].as_array().unwrap() {
                let key = key.as_str().unwrap();
                let field = &schema["properties"][key];
                args[key] = if let Some(choices) = field["enum"].as_array() {
                    choices[0].clone()
                } else if field["type"].is_array() {
                    Value::Null
                } else {
                    match field["type"].as_str().unwrap() {
                        "array" => json!(["item:1"]),
                        "integer" => json!(1),
                        "string" => json!("fixture"),
                        kind => panic!("missing schema fixture for {kind}"),
                    }
                };
            }
            assert_eq!(
                args.as_object().unwrap().len(),
                schema["properties"].as_object().unwrap().len()
            );
            assert_eq!(Tool::decode(name, &args.to_string()).unwrap().name(), name);
            if name == "get_file_metadata" {
                assert!(Tool::decode(name, r#"[["item:1"]]"#).is_err());
            }
            args["unexpected"] = json!(true);
            assert!(Tool::decode(name, &args.to_string()).is_err(), "{name}");
            assert!(Tool::decode(name, "[]").is_err(), "{name}");
        }
    }
    #[test]
    fn only_supported_completed_calls_can_be_proposed_and_replayed() {
        let mut call = json!({"type":"function_call","namespace":"storage","name":"get_scan_status",
            "arguments":"{}","call_id":"call_fixture","status":"completed"});
        let output = json!([{"type":"reasoning","encrypted_content":"opaque"}, call.clone()]);
        let reply = completed_reply(&output).unwrap().unwrap();
        assert_eq!(reply.call.tool.name(), "get_scan_status");
        let request = attach_output(
            &json!({"input":[{"role":"user","content":"Status"}]}),
            &reply,
            &json!({"status":"running"}),
        )
        .unwrap();
        assert_eq!(request["input"][3]["call_id"], "call_fixture");
        assert_eq!(request["input"][3]["type"], "function_call_output");
        assert!(completed_reply(&json!([call.clone(), call.clone()])).is_err());
        call["name"] = json!("delete_files");
        assert!(completed_reply(&json!([call.clone()])).is_err());
        call["name"] = json!("start_scan");
        call["arguments"] = json!(r#"{"scope":"system","path":"/"}"#);
        assert!(completed_reply(&json!([call.clone()])).is_err());
        call["arguments"] = json!(r#"{"scope":"system","directory":null}"#);
        assert!(matches!(
            completed_reply(&json!([call])).unwrap().unwrap().call.tool,
            Tool::StartScan(_)
        ));
    }
}
