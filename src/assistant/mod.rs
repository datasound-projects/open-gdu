mod agent;
mod app_tools;
mod auth;
mod context;
mod mcp;
mod provider;
mod security_case;
mod tools;
mod ui;

use anyhow::{Result, anyhow, bail};
pub use app_tools::State;
pub use context::{MAX_ITEMS, Selection};
use eframe::egui::Context;
use provider::{Answer, Model, ProviderError};
use serde_json::Value;
use std::{
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, Sender},
    },
    thread,
    time::Duration,
};
pub use ui::{Assistant, SecurityCase, SecurityResult};

fn call_id(item: &Value) -> Option<&str> {
    item["call_id"].as_str().filter(|id| {
        !id.is_empty()
            && id.len() <= 128
            && id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
    })
}

enum Command {
    Connect(Option<String>),
    Switch(String),
    Catalog,
    SignOut,
    Infer(Value),
    Investigate(security_case::Scope),
}

struct Account {
    id: String,
    label: String,
    connected: bool,
}

struct AccountState {
    list: Vec<Account>,
    active: Option<String>,
}

impl From<&auth::Vault> for AccountState {
    fn from(vault: &auth::Vault) -> Self {
        Self {
            list: vault
                .accounts
                .iter()
                .enumerate()
                .map(|(i, a)| Account {
                    id: a.client_id.clone(),
                    label: format!(
                        "{} · {}",
                        a.email.as_deref().unwrap_or("ChatGPT account"),
                        i + 1
                    ),
                    connected: a.tokens.is_some(),
                })
                .collect(),
            active: vault
                .account()
                .filter(|a| a.tokens.is_some())
                .map(|a| a.client_id.clone()),
        }
    }
}

enum Event {
    State(AccountState),
    Catalog(Vec<Model>),
    Answer(Answer),
    Error(String),
    Ready,
}

struct Worker {
    tx: Sender<Command>,
    rx: Receiver<Event>,
    cancelled: Arc<AtomicBool>,
    preview: Arc<Mutex<String>>,
}

impl Worker {
    fn new(ctx: &Context, initial: Option<Command>) -> Result<Self> {
        let (tx, commands) = mpsc::channel();
        let (events, rx) = mpsc::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let preview = Arc::new(Mutex::new(String::new()));
        let ctx = ctx.clone();
        let token = cancelled.clone();
        let output = preview.clone();
        thread::Builder::new()
            .name("Open-GDU ChatGPT".into())
            .spawn(move || {
                let send = |event| {
                    let _ = events.send(event);
                    ctx.request_repaint();
                };
                if let Err(error) = run(initial, commands, send, &token, &output, &ctx) {
                    let _ = events.send(Event::Error(format!("{error:#}")));
                    let _ = events.send(Event::Ready);
                    ctx.request_repaint();
                }
            })?;
        Ok(Self {
            tx,
            rx,
            cancelled,
            preview,
        })
    }

    fn clear_preview(&self) {
        if let Ok(mut text) = self.preview.lock() {
            text.clear();
        }
    }

    fn issue(&self, command: Command) -> Result<()> {
        self.cancelled.store(false, Ordering::Relaxed);
        self.clear_preview();
        self.tx
            .send(command)
            .map_err(|_| anyhow!("Assistant session stopped. Restart the assistant to try again."))
    }

    fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.cancel();
    }
}

fn run(
    mut initial: Option<Command>,
    commands: Receiver<Command>,
    send: impl Fn(Event),
    cancelled: &AtomicBool,
    preview: &Mutex<String>,
    ctx: &Context,
) -> Result<()> {
    let _lock = auth::lock()?;
    let mut vault = auth::Vault::load()?;
    let client = provider::client()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    if let Err(error) = vault.restore() {
        send(Event::Error(format!("{error:#}")));
    }
    send(Event::State(AccountState::from(&vault)));
    if vault.account().is_some_and(|a| a.tokens.is_some()) {
        match runtime.block_on(catalog(&client, &mut vault)) {
            Ok(models) => send(Event::Catalog(models)),
            Err(error) => send(Event::Error(format!("{error:#}"))),
        }
        send(Event::State(AccountState::from(&vault)));
    }
    if initial.is_none() {
        send(Event::Ready);
    }
    loop {
        let command = if let Some(command) = initial.take() {
            command
        } else if let Some(until) = vault.session_remaining() {
            match commands.recv_timeout(until) {
                Ok(command) => command,
                Err(mpsc::RecvTimeoutError::Timeout) => {
                    vault.restore()?;
                    send(Event::State(AccountState::from(&vault)));
                    continue;
                }
                Err(mpsc::RecvTimeoutError::Disconnected) => break,
            }
        } else if let Ok(command) = commands.recv() {
            command
        } else {
            break;
        };
        let result = runtime.block_on(async {
            match command {
                Command::Connect(id) => {
                    tokio::select! {
                        result = vault.connect(&client, id.as_deref()) => result?,
                        _ = wait_for_cancel(cancelled) => bail!("Sign-in cancelled."),
                    }
                    send(Event::State(AccountState::from(&vault)));
                    send(Event::Catalog(Vec::new()));
                    send(Event::Catalog(catalog(&client, &mut vault).await?));
                }
                Command::Switch(id) => {
                    vault.use_account(&id)?;
                    send(Event::State(AccountState::from(&vault)));
                    send(Event::Catalog(Vec::new()));
                    send(Event::Catalog(catalog(&client, &mut vault).await?));
                }
                Command::Catalog => send(Event::Catalog(catalog(&client, &mut vault).await?)),
                Command::SignOut => {
                    let result = vault.sign_out(&client).await;
                    send(Event::Catalog(Vec::new()));
                    result?;
                }
                Command::Investigate(review) => {
                    let access = vault.access(&client, false).await?;
                    let result = tokio::select! {
                        result = tokio::time::timeout(Duration::from_secs(90), review.run(&client, &access)) => result?,
                        _ = wait_for_cancel(cancelled) => bail!("Response stopped."),
                    };
                    send(Event::Answer(result?));
                }
                Command::Infer(request) => {
                    // Let a rotating refresh token be replaced even if Stop is pressed.
                    let access = vault.access(&client, false).await?;
                    if cancelled.load(Ordering::Relaxed) {
                        bail!("Response stopped.");
                    }
                    let delta = |piece: &str| {
                        if let Ok(mut text) = preview.lock() {
                            text.push_str(piece);
                        }
                        ctx.request_repaint_after(Duration::from_millis(30));
                    };
                    let result = tokio::select! {
                        result = provider::infer(&client, &access, &request, delta) => result,
                        _ = wait_for_cancel(cancelled) => bail!("Response stopped."),
                    };
                    match result {
                        Ok(answer) => send(Event::Answer(answer)),
                        Err(error) if unauthenticated(&error) => {
                            vault.access(&client, true).await?;
                            bail!(
                                "ChatGPT authorization was renewed. Review and retry the request."
                            );
                        }
                        Err(error) => return Err(error),
                    }
                }
            }
            Ok(())
        });
        send(Event::State(AccountState::from(&vault)));
        if let Err(error) = result {
            send(Event::Error(format!("{error:#}")));
        }
        send(Event::Ready);
    }
    Ok(())
}

async fn catalog(client: &reqwest::Client, vault: &mut auth::Vault) -> Result<Vec<Model>> {
    let access = vault.access(client, false).await?;
    match provider::models(client, &access).await {
        Err(error) if unauthenticated(&error) => {
            let access = vault.access(client, true).await?;
            provider::models(client, &access).await
        }
        result => result,
    }
}

fn unauthenticated(error: &anyhow::Error) -> bool {
    error
        .downcast_ref::<ProviderError>()
        .is_some_and(|error| error.status == reqwest::StatusCode::UNAUTHORIZED)
}

async fn wait_for_cancel(cancelled: &AtomicBool) {
    while !cancelled.load(Ordering::Relaxed) {
        tokio::time::sleep(Duration::from_millis(35)).await;
    }
}
