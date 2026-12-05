//! MCP tools over an app-owned, in-process JSON-RPC transport.
//! A tool call produces a proposal. Only the application's approval path can run it.
use super::tools::{self, Tool};
use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use std::sync::{LazyLock, Mutex};

const VERSION: &str = "2025-11-25";

#[derive(Default)]
enum Phase {
    #[default]
    Connect,
    Confirm,
    Ready,
}

#[derive(Default)]
struct Server {
    phase: Phase,
}

enum Dispatch {
    Reply(Value),
    Proposal(Tool),
    Notification,
}

impl Server {
    fn receive(&mut self, request: &Value) -> Result<Dispatch> {
        ensure!(request["jsonrpc"] == "2.0", "Invalid MCP envelope.");
        let method = request["method"].as_str().context("Missing MCP method.")?;
        if method == "notifications/initialized" {
            ensure!(
                matches!(self.phase, Phase::Confirm) && request.get("id").is_none(),
                "Unexpected MCP initialization notification."
            );
            self.phase = Phase::Ready;
            return Ok(Dispatch::Notification);
        }
        let id = &request["id"];
        ensure!(id.is_string() || id.is_i64(), "Invalid MCP request ID.");
        let reply = |result| Ok(Dispatch::Reply(response(id, result)));
        match (&self.phase, method) {
            (Phase::Connect, "initialize") => {
                self.phase = Phase::Confirm;
                reply(json!({
                    "protocolVersion": VERSION,
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "open-gdu", "version": env!("CARGO_PKG_VERSION")}
                }))
            }
            (Phase::Ready, "ping") => reply(json!({})),
            (Phase::Ready, "tools/list") => reply(json!({"tools": tools::catalog()})),
            (Phase::Ready, "tools/call") => {
                let params = &request["params"];
                let name = params["name"].as_str().context("Missing MCP tool name.")?;
                let args = params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({}));
                ensure!(args.is_object(), "MCP tool arguments must be an object.");
                Tool::decode(name, &args.to_string()).map(Dispatch::Proposal)
            }
            _ => bail!("MCP method unavailable in the current session."),
        }
    }

    fn connected() -> Self {
        let mut server = Self::default();
        let info = server.receive(&json!({
            "jsonrpc": "2.0", "id": 0, "method": "initialize",
            "params": {"protocolVersion": VERSION, "capabilities": {},
                "clientInfo": {"name": "open-gdu-assistant", "version": env!("CARGO_PKG_VERSION")}}
        })).expect("local MCP initialization");
        assert!(
            matches!(info, Dispatch::Reply(reply) if reply["result"]["protocolVersion"] == VERSION)
        );
        server
            .receive(&json!({
                "jsonrpc": "2.0", "method": "notifications/initialized"
            }))
            .expect("local MCP initialization notification");
        server
    }
}

// Each dispatch borrows the initialized app-owned endpoint. Conversations keep
// their own approval, scan identity, references, cancellation and result state.
fn request(message: &Value) -> Result<Dispatch> {
    static SERVER: LazyLock<Mutex<Server>> = LazyLock::new(|| Mutex::new(Server::connected()));
    SERVER
        .lock()
        .map_err(|_| anyhow::anyhow!("The local MCP server is unavailable."))?
        .receive(message)
}

fn response(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

pub(super) fn list_tools() -> Value {
    let Dispatch::Reply(reply) = request(&json!({
        "jsonrpc": "2.0", "id": 1, "method": "tools/list"
    }))
    .expect("local MCP discovery") else {
        unreachable!("MCP list result")
    };
    reply["result"].clone()
}

pub(super) fn propose(message: &Value) -> Result<Tool> {
    ensure!(
        message["method"] == "tools/call",
        "Expected an MCP tool request."
    );
    let Dispatch::Proposal(tool) = request(message)? else {
        bail!("Expected an MCP tool request.")
    };
    Ok(tool)
}

pub(super) fn tool_result(id: &str, data: Value) -> Value {
    response(
        &json!(id),
        json!({
            "content": [{"type": "text", "text": data.to_string()}],
            "structuredContent": data
        }),
    )
}

#[cfg(test)]
#[test]
fn local_protocol_lists_tools_and_only_proposes_approved_capabilities() {
    let call =
        |name| json!({"jsonrpc":"2.0","id":"query","method":"tools/call","params":{"name":name}});
    assert!(Server::default().receive(&call("get_scan_status")).is_err());
    assert!(matches!(
        propose(&call("get_scan_status")).unwrap(),
        Tool::Status
    ));
    assert!(matches!(
        propose(&call("get_cleanup_basket")).unwrap(),
        Tool::Basket(_)
    ));
    assert!(
        propose(
            &json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{
        "name":"get_cleanup_basket","arguments":{"confirm":true,"delete":true}}})
        )
        .is_err()
    );
    for capability in [
        "delete_files",
        "authorize_cleanup",
        "move_to_trash",
        "delete_permanently",
        "remove_application",
        "apply_cleanup",
        "execute_shell",
        "terminate_process",
    ] {
        assert!(propose(&call(capability)).is_err(), "{capability}");
    }
    assert!(propose(&json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"get_scan_status","arguments":{"path":"/"}}})).is_err());
    assert!(
        list_tools()["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|tool| tool["name"] == "get_model_storage")
    );
    let result = tool_result("query", json!({"available_bytes":123}));
    assert_eq!(result["id"], "query");
    assert_eq!(
        result["result"]["structuredContent"]["available_bytes"],
        123
    );
}
