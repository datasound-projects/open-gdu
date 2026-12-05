use super::{
    AccountState, Command, Event, Model, Worker,
    agent::{Agent, Card, PanelEvent},
    app_tools::{Interaction, ItemAction, LocalWork, State},
    auth,
    context::{self, MAX_EXCERPT, Selection},
    provider::{self, Message},
};
use crate::{
    charts::{EDGE, GREEN, MUTED, PANEL, SILVER, WHITE},
    visual::{self, command, line, progress},
};
use anyhow::{Context as _, Result, ensure};
use eframe::egui::{
    self, Align, Button, Frame, Id as WidgetId, Layout, Margin, RichText, ScrollArea, TextEdit, Ui,
    text::{LayoutJob, TextFormat},
};
use open_gdu::{
    gdu::Scan,
    model::{Id, Settings},
};
use pulldown_cmark::{Event as Markdown, Options, Parser, Tag, TagEnd};
use serde_json::{Value, json};
use std::{
    collections::HashMap,
    sync::{
        Arc,
        mpsc::{self, Receiver, TryRecvError},
    },
};

const MAX_PROMPT: usize = 6000;
const MAX_CONVERSATIONS: usize = 8;
const MAX_TURNS: usize = 24;
const MAX_CHAT_BYTES: usize = 384 << 10;
type Excerpt = std::result::Result<String, String>;

const QUESTIONS: [(&str, &[(&str, &str)]); 5] = [
    (
        "Storage",
        &[
            ("Largest items", "What is consuming most of my storage?"),
            (
                "Available space",
                "Why is my available disk space decreasing?",
            ),
            (
                "Fastest growth",
                "Which files and directories are growing the fastest?",
            ),
        ],
    ),
    (
        "Cleanup",
        &[
            (
                "Space I could recover",
                "How much storage could I recover, and which estimates need review?",
            ),
            (
                "Files and caches to review",
                "Which files and caches should I review for cleanup?",
            ),
            (
                "Verified duplicates",
                "Show me verified duplicate files and explain which copy to keep.",
            ),
            (
                "Apps and development tools",
                "Which applications or development resources consume the most storage, and what evidence exists about usage?",
            ),
        ],
    ),
    (
        "AI & Development",
        &[
            (
                "Local AI models",
                "Which local AI models or recognized model weight files are in the latest scan?",
            ),
            (
                "AI model storage",
                "How much storage do local AI models, caches, and shared weights consume?",
            ),
            (
                "Environments and dependencies",
                "Which development environments, dependencies and caches should I review? State where usage is unknown.",
            ),
        ],
    ),
    (
        "Security",
        &[
            (
                "Security risks to review",
                "What potential security risks are supported by the latest local security observations?",
            ),
            (
                "Processes and connections",
                "What unusual process or network observations were recorded? Explain the coverage and avoid inferring compromise from ports alone.",
            ),
            (
                "Latest findings",
                "Explain the latest security findings and what to check next.",
            ),
        ],
    ),
    (
        "System",
        &[
            (
                "Latest scan status",
                "Analyze the latest system scan and explain its age and coverage.",
            ),
            (
                "Priorities",
                "What are the most important actions supported by the latest storage and security evidence?",
            ),
            (
                "System report",
                "Generate a brief storage, cleanup and security report using available local evidence.",
            ),
        ],
    ),
];

fn recommended_question(ui: &mut Ui, page: crate::app::View) -> Option<&'static str> {
    use crate::app::View;
    let first = match page {
        View::Workspace | View::Applications => 2,
        View::Cybersecurity => 3,
        View::Cleanup | View::PastActions | View::Suggestions | View::Duplicates | View::Rescue => {
            1
        }
        _ => 0,
    };
    let mut selected = None;
    ui.horizontal_wrapped(|ui| {
        let (title, question) = QUESTIONS[first].1[0];
        if ui.button(title).on_hover_text(question).clicked() {
            selected = Some(question);
        }
        ui.menu_button("Questions", |ui| {
            for (group, questions) in QUESTIONS {
                ui.menu_button(group, |ui| {
                    for &(title, question) in questions {
                        if ui.button(title).on_hover_text(question).clicked() {
                            selected = Some(question);
                            ui.close_kind(egui::UiKind::Menu);
                        }
                    }
                });
            }
        });
    });
    selected
}

#[derive(Default)]
struct Conversation {
    title: String,
    turns: Vec<Turn>,
}

struct Turn {
    question: String,
    answer: String,
    blocks: Vec<AnswerBlock>,
    sent_context: bool,
    cards: Vec<Card>,
}

impl Turn {
    fn new(question: String, answer: String, sent_context: bool, cards: Vec<Card>) -> Self {
        let blocks = answer_blocks(&answer);
        Self {
            question,
            answer,
            blocks,
            sent_context,
            cards,
        }
    }
}

pub struct SecurityCase {
    pub id: u64,
    pub revision: u32,
    pub facts: Value,
}

pub struct SecurityResult {
    pub(crate) id: u64,
    pub(crate) revision: u32,
    pub(crate) outcome: std::result::Result<String, &'static str>,
}

struct Review {
    body: Value,
    account: String,
    question: String,
    includes_context: bool,
    tool_result: bool,
    security: bool,
    preview: String,
    shared: String,
}

pub struct Assistant {
    pub shown: bool,
    collapsed: bool,
    worker: Option<Worker>,
    accounts: AccountState,
    models: Vec<Model>,
    model: String,
    effort: Option<String>,
    active_job: Option<&'static str>,
    notice: String,
    chats: Vec<Conversation>,
    account_chats: HashMap<String, (Vec<Conversation>, usize)>,
    chat: usize,
    prompt: String,
    selection: Option<Selection>,
    context_open: bool,
    whole_scan: bool,
    names: bool,
    paths: bool,
    excerpt: Option<String>,
    excerpt_job: Option<Receiver<Excerpt>>,
    attach_excerpt: bool,
    send_history: bool,
    storage_tools: bool,
    agent: Agent,
    review: Option<Review>,
    sent: Option<(String, bool)>,
    in_flight_result: Option<Value>,
    partial: String,
    usage: Option<(u64, u64)>,
    pause: bool,
    security_case: Option<SecurityCase>,
    security_sent: Option<(u64, u32)>,
    security_result: Option<SecurityResult>,
}

impl Default for Assistant {
    fn default() -> Self {
        Self {
            shown: false,
            collapsed: false,
            worker: None,
            accounts: AccountState {
                list: Vec::new(),
                active: None,
            },
            models: Vec::new(),
            model: String::new(),
            effort: None,
            active_job: None,
            notice: String::new(),
            chats: vec![Conversation::default()],
            account_chats: HashMap::new(),
            chat: 0,
            prompt: String::new(),
            selection: None,
            context_open: false,
            whole_scan: false,
            names: false,
            paths: false,
            excerpt: None,
            excerpt_job: None,
            attach_excerpt: false,
            send_history: true,
            storage_tools: true,
            agent: Agent::default(),
            review: None,
            sent: None,
            in_flight_result: None,
            partial: String::new(),
            usage: None,
            pause: false,
            security_case: None,
            security_sent: None,
            security_result: None,
        }
    }
}

impl Assistant {
    pub fn reviewing(&self) -> bool {
        self.review.is_some()
    }

    pub fn expanded(&self) -> bool {
        self.shown && !self.collapsed
    }

    pub fn toggle(&mut self, ctx: &egui::Context) {
        self.shown = !self.shown || self.collapsed;
        if self.shown {
            self.open(ctx);
        } else {
            self.review = None;
            self.security_case = None;
        }
    }

    fn open(&mut self, ctx: &egui::Context) {
        self.shown = true;
        self.collapsed = false;
        if self.worker.is_none() {
            self.start_worker(ctx, None, "Checking AI connection");
        }
    }

    pub fn restored(ctx: &egui::Context) -> Self {
        let mut assistant = Self::default();
        if auth::Vault::registered() {
            assistant.start_worker(ctx, None, "Checking AI connection");
        }
        assistant
    }

    fn start_worker(
        &mut self,
        ctx: &egui::Context,
        initial: Option<Command>,
        status: &'static str,
    ) {
        match Worker::new(ctx, initial) {
            Ok(worker) => {
                self.worker = Some(worker);
                self.active_job = Some(status);
                self.notice.clear();
            }
            Err(error) => self.notice = error.to_string(),
        }
    }

    pub fn connection_status(&self) -> (&'static str, egui::Color32) {
        match (self.active_job, self.accounts.active.is_some()) {
            (Some("Waiting for browser sign-in"), _) => ("Waiting for browser sign-in", SILVER),
            (Some("Checking AI connection"), false) => ("Checking connection", MUTED),
            (_, true) => ("Connected", GREEN),
            (_, false) if !self.accounts.list.is_empty() => ("Sign-in required", MUTED),
            _ => ("Disconnected", MUTED),
        }
    }

    fn account_command(&mut self, ctx: &egui::Context, command: Command, status: &'static str) {
        if self.worker.is_some() {
            self.queue(command, status);
        } else {
            self.start_worker(ctx, Some(command), status);
        }
    }

    pub fn connection_controls(&mut self, ui: &mut Ui) {
        ui.add_enabled_ui(self.active_job.is_none() && self.sent.is_none(), |ui| {
            self.account_controls(ui);
        });
        if self.active_job == Some("Waiting for browser sign-in")
            && ui.small_button("Cancel sign-in").clicked()
            && let Some(worker) = &self.worker
        {
            worker.cancel();
        }
        if !self.notice.is_empty() && !self.shown && self.accounts.active.is_none() {
            ui.label(egui::RichText::new(&self.notice).color(SILVER).size(11.5));
        }
    }

    pub fn attach(&mut self, ctx: &egui::Context, selection: Selection, question: &str) {
        self.open(ctx);
        self.clear_selection();
        self.selection = Some(selection);
        if !question.is_empty() {
            self.prompt = question.into();
        }
    }

    pub fn prefill(&mut self, ctx: &egui::Context, question: &str) {
        self.open(ctx);
        self.clear_selection();
        self.whole_scan = false;
        self.prompt = question.into();
    }

    pub fn investigate_security(&mut self, ctx: &egui::Context, case: SecurityCase) {
        if self.security_sent.is_some() || self.sent.is_some() || self.review.is_some() {
            self.open(ctx);
            self.notice =
                "Finish the current request before starting the next security review.".into();
            return;
        }
        self.open(ctx);
        self.security_case = Some(case);
        self.notice =
            "Security review ready. Only the displayed structured observations can be sent.".into();
    }

    pub fn cancel_security(&mut self) {
        self.security_case = None;
        if self.review.as_ref().is_some_and(|review| review.security) {
            self.review = None;
        }
        if self.security_sent.is_some()
            && let Some(worker) = &self.worker
        {
            worker.cancel();
        }
    }

    pub fn security_progress(&self) -> Option<(u64, &'static str)> {
        self.security_sent
            .map(|(id, _)| (id, "AI review in progress"))
            .or_else(|| {
                self.security_case
                    .as_ref()
                    .map(|case| (case.id, "Awaiting AI disclosure approval"))
            })
    }

    pub fn take_security_result(&mut self) -> Option<SecurityResult> {
        self.security_result.take()
    }

    fn prepare_security(&self) -> Result<Review> {
        let account = self
            .accounts
            .active
            .clone()
            .context("Connect a ChatGPT account first.")?;
        ensure!(
            !self.model.is_empty() && !self.pause && self.active_job.is_none(),
            "The Assistant is unavailable for a security review right now."
        );
        let case = self
            .security_case
            .as_ref()
            .context("The inbox event is unavailable.")?;
        let approved = serde_json::to_string_pretty(&case.facts)?;
        ensure!(
            approved.len() <= 4096,
            "The approved security evidence exceeds its limit."
        );
        let scope = super::security_case::Scope::request(
            &self.model,
            self.effort.as_deref(),
            case.facts.clone(),
        );
        let body = scope.body;
        Ok(Review {
            preview: approved,
            shared: "One Security Inbox finding and its evidence. ChatGPT can request up to two sections of this case.".into(),
            body,
            account,
            question: "Security Inbox review".into(),
            includes_context: true,
            tool_result: false,
            security: true,
        })
    }

    fn clear_selection(&mut self) {
        self.selection = None;
        self.excerpt = None;
        self.excerpt_job = None;
        self.attach_excerpt = false;
        self.names = false;
        self.paths = false;
        self.review = None;
    }

    fn collect(&mut self) {
        if let Some(result) = self
            .excerpt_job
            .as_ref()
            .and_then(|job| match job.try_recv() {
                Ok(result) => Some(result),
                Err(TryRecvError::Disconnected) => Some(Err("The local preview stopped.".into())),
                Err(TryRecvError::Empty) => None,
            })
        {
            self.excerpt_job = None;
            match result {
                Ok(text) => self.excerpt = Some(text),
                Err(error) => self.notice = error,
            }
        }
        while let Some(worker) = &self.worker {
            let event = match worker.rx.try_recv() {
                Ok(event) => event,
                Err(TryRecvError::Empty) => break,
                Err(TryRecvError::Disconnected) => {
                    self.worker = None;
                    self.active_job = None;
                    self.accounts.active = None;
                    break;
                }
            };
            match event {
                Event::State(accounts) => {
                    if self.accounts.active != accounts.active {
                        self.switch_history(accounts.active.as_deref());
                        self.usage = None;
                        self.pause = false;
                    }
                    self.accounts = accounts;
                }
                Event::Catalog(models) => self.update_models(models),
                Event::Answer(mut answer) => {
                    if let Some((id, revision)) = self.security_sent.take() {
                        self.usage = answer.usage;
                        let outcome = if answer.tool.is_some() || answer.inbox_call.is_some() {
                            Err(
                                "The provider requested an unavailable operation. Local evidence is still available.",
                            )
                        } else if answer.text.trim().is_empty() {
                            Err(
                                "The provider returned no assessment. Local evidence is still available.",
                            )
                        } else {
                            Ok(context::redact(&answer.text))
                        };
                        self.security_result = Some(SecurityResult {
                            id,
                            revision,
                            outcome,
                        });
                        self.partial.clear();
                        continue;
                    }
                    if let Some(request) = self.in_flight_result.take() {
                        self.agent.continued(request);
                    }
                    self.usage = answer.usage;
                    match self.agent.receive(&mut answer) {
                        Ok(true) => self.partial = answer.text,
                        Ok(false) => self.finish_turn(answer.text),
                        Err(error) => {
                            self.notice = error.to_string();
                            self.finish_turn(answer.text);
                        }
                    }
                }
                Event::Error(error) => self.request_failed(error),
                Event::Ready => self.active_job = None,
            }
        }
    }

    fn update_models(&mut self, models: Vec<Model>) {
        let selected = models
            .iter()
            .find(|model| model.slug == self.model)
            .or_else(|| models.first());
        self.effort = self.effort.take().filter(|effort| {
            selected.is_some_and(|model| {
                model.slug == self.model
                    && model
                        .supported_reasoning_levels
                        .iter()
                        .any(|level| level.effort == *effort)
            })
        });
        self.model = selected.map_or_else(String::new, |model| model.slug.clone());
        self.models = models;
    }

    fn request_failed(&mut self, error: String) {
        if let Some((id, revision)) = self.security_sent.take() {
            self.security_result = Some(SecurityResult {
                id,
                revision,
                outcome: Err("AI review failed or was stopped. Local evidence is still available."),
            });
        }
        if error.contains("app limit was reached") {
            self.pause = true;
        }
        if self.sent.is_some() {
            self.partial = self
                .worker
                .as_ref()
                .and_then(|worker| worker.preview.lock().ok())
                .map(|text| text.clone())
                .unwrap_or_default();
        }
        if self.in_flight_result.take().is_some() {
            self.notice = format!("{error} Review the local result to try again.");
            return;
        }
        if let Some((question, _)) = self.sent.take() {
            self.agent.take_cards();
            self.prompt = question;
        }
        self.notice = error;
    }

    fn finish_turn(&mut self, answer: String) {
        self.in_flight_result = None;
        let cards = self.agent.take_cards();
        if let Some((question, sent_context)) = self.sent.take() {
            let chat = &mut self.chats[self.chat];
            if chat.title.is_empty() {
                chat.title = question.chars().take(35).collect();
            }
            chat.turns
                .push(Turn::new(question, answer, sent_context, cards));
            while chat.turns.len() > MAX_TURNS
                || chat
                    .turns
                    .iter()
                    .map(|turn| turn.question.len() + turn.answer.len())
                    .sum::<usize>()
                    > MAX_CHAT_BYTES
            {
                chat.turns.remove(0);
            }
        }
        self.partial.clear();
    }

    pub fn tool_started(&mut self, result: Result<LocalWork>) {
        if let Some(error) = self.agent.started(result) {
            self.notice = error;
        }
    }

    fn switch_history(&mut self, new: Option<&str>) {
        if let Some(old) = &self.accounts.active {
            self.account_chats
                .insert(old.clone(), (std::mem::take(&mut self.chats), self.chat));
            self.clear_draft();
            self.sent = None;
            self.in_flight_result = None;
            self.agent.take_cards();
        }
        (self.chats, self.chat) = new
            .and_then(|id| self.account_chats.remove(id))
            .unwrap_or_else(|| (vec![Conversation::default()], 0));
    }

    fn queue(&mut self, command: Command, label: &'static str) {
        if self.active_job.is_some() {
            return;
        }
        match self
            .worker
            .as_ref()
            .context("Open the assistant first")
            .and_then(|w| w.issue(command))
        {
            Ok(()) => {
                self.notice.clear();
                self.active_job = Some(label);
            }
            Err(error) => {
                self.worker = None;
                self.notice = error.to_string();
            }
        }
    }

    pub fn panel(&mut self, ui: &mut Ui, state: &State<'_>) -> Option<Interaction> {
        self.collect();
        if self.shown
            && self.security_case.is_some()
            && self.review.is_none()
            && let Ok(review) = self.prepare_security()
        {
            self.review = Some(review);
        }
        if let Some(error) = self.agent.poll() {
            self.notice = error;
        }
        let scan = state.scan;
        if self
            .selection
            .as_ref()
            .is_some_and(|s| !scan.is_some_and(|scan| Arc::ptr_eq(scan, &s.scan)))
        {
            self.clear_selection();
        }
        if self
            .selection
            .as_ref()
            .is_some_and(|s| s.items.iter().any(|&id| !state.can_share_item(&s.scan, id)))
        {
            self.clear_selection();
            self.notice = "An attached item requires local security review.".into();
        }
        if scan.is_none() && self.whole_scan {
            self.whole_scan = false;
            self.review = None;
        }
        if !self.shown {
            if self.active_job.is_none()
                && !self.accounts.list.iter().any(|account| account.connected)
            {
                self.worker = None;
            }
            return None;
        }
        if self.collapsed {
            return None;
        }
        let mut event = None;
        let width = ui.available_width();
        if width >= 930.0 {
            let max_width = (width - 615.0).clamp(315.0, 580.0);
            egui::Panel::right("assistant")
                .show_separator_line(true)
                .default_size(368.0_f32.min(max_width))
                .size_range(315.0..=max_width)
                .resizable(true)
                .frame(Frame::new().fill(PANEL).inner_margin(Margin::same(12)))
                .show(ui, |ui| self.panel_contents(ui, state, &mut event));
        } else {
            let ctx = ui.ctx().clone();
            let area = ctx.content_rect();
            let panel_height = (area.height() - 129.0).max(390.0);
            let panel_width = (area.width() * 0.47).clamp(310.0, 430.0);
            egui::Window::new("AI Assistant")
                .id(WidgetId::unique("assistant-float"))
                .title_bar(false)
                .collapsible(false)
                .default_width(panel_width)
                .min_width(295.0)
                .max_width((area.width() - 84.0).min(500.0))
                .default_height(panel_height)
                .min_height(380.0)
                .max_height(panel_height)
                .default_pos(egui::pos2(
                    area.right() - panel_width - 37.0,
                    area.top() + 62.0,
                ))
                .frame(visual::surface(PANEL))
                .show(&ctx, |ui| {
                    // Set a finite composer/transcript budget before laying out nested panels.
                    ui.set_height(ui.available_height().clamp(380.0, panel_height));
                    self.panel_contents(ui, state, &mut event);
                });
        }
        let interaction = match event {
            Some(PanelEvent::App(interaction)) => Some(interaction),
            Some(PanelEvent::Review) => {
                match self.prepare_tool_result(state) {
                    Ok(review) => self.review = Some(review),
                    Err(error) => self.notice = error.to_string(),
                }
                None
            }
            Some(PanelEvent::Finish) => {
                let text = std::mem::take(&mut self.partial);
                self.finish_turn(text);
                None
            }
            None => None,
        };
        self.review_ui(ui.ctx(), state);
        interaction
    }

    fn panel_contents(&mut self, ui: &mut Ui, state: &State<'_>, event: &mut Option<PanelEvent>) {
        visual::trailing(ui, |ui| {
            if ui
                .small_button("×")
                .on_hover_text("Hide AI Assistant")
                .clicked()
            {
                self.shown = false;
                self.review = None;
            }
            if ui
                .small_button("–")
                .on_hover_text("Collapse AI Assistant")
                .clicked()
            {
                self.collapsed = true;
                self.review = None;
            }
            ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                line(ui, "AI Assistant", WHITE, 16.0);
            });
        });
        let height = (ui.available_height() * 0.25).clamp(76.0, 150.0);
        ScrollArea::vertical()
            .id_salt("assistant-toolbar")
            .max_height(height)
            .show(ui, |ui| self.toolbar(ui));
        ui.separator();
        self.chat_ui(ui, state, event);
    }

    fn toolbar(&mut self, ui: &mut Ui) {
        let mut command = None;
        let ready = self.active_job.is_none() && self.sent.is_none();
        let connected = self.accounts.active.is_some();
        ui.add_enabled_ui(ready, |ui| {
            ui.horizontal_wrapped(|ui| {
                if connected && self.model_menu(ui) {
                    self.pause = false;
                    command = Some((Command::Catalog, "Loading available models"));
                }
                self.account_controls(ui);
                if connected || self.chats.len() > 1 || !self.chats[self.chat].turns.is_empty() {
                    self.chat_menu(ui);
                }
            });
        });
        if let Some((command, job)) = command {
            self.queue(command, job);
        }
        if let Some(job) = self.active_job {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(job).size(11.0).color(SILVER));
                if matches!(
                    job,
                    "Waiting for browser sign-in"
                        | "Generating response"
                        | "Reviewing security evidence"
                ) && ui.small_button("Stop").clicked()
                    && let Some(worker) = &self.worker
                {
                    worker.cancel();
                }
            });
        }
        if self.security_case.is_some()
            && self.review.is_none()
            && ui.small_button("Cancel pending security review").clicked()
        {
            self.security_case = None;
        }
        if !self.notice.is_empty() {
            ui.label(RichText::new(&self.notice).size(11.0).color(SILVER));
        }
    }

    fn account_controls(&mut self, ui: &mut Ui) {
        let mut command = None;
        let connected = self.accounts.active.is_some();
        if !connected
            && self.accounts.list.len() <= 1
            && ui
                .add(visual::command(false, "Connect AI"))
                .on_hover_text(
                    "Sign in to ChatGPT in your browser. Your connection is saved in Keychain.",
                )
                .clicked()
        {
            let saved = self.accounts.list.first().map(|account| account.id.clone());
            command = Some((Command::Connect(saved), "Waiting for browser sign-in"));
        }
        if connected || !self.accounts.list.is_empty() {
            let caption = if connected { "ChatGPT" } else { "Accounts" };
            ui.menu_button(caption, |ui| {
                for account in &self.accounts.list {
                    if Some(&account.id) == self.accounts.active.as_ref() {
                        line(ui, crate::charts::trim(&account.label, 34), GREEN, 11.0)
                            .on_hover_text(&account.label);
                    } else if ui
                        .button(crate::charts::trim(&account.label, 34))
                        .on_hover_text(&account.label)
                        .clicked()
                    {
                        command = Some(if account.connected {
                            (Command::Switch(account.id.clone()), "Switching account")
                        } else {
                            (
                                Command::Connect(Some(account.id.clone())),
                                "Waiting for browser sign-in",
                            )
                        });
                        ui.close();
                    }
                }
                ui.separator();
                if ui.button("Add account").clicked() {
                    command = Some((Command::Connect(None), "Waiting for browser sign-in"));
                    ui.close();
                }
                if connected && ui.button("Disconnect").clicked() {
                    command = Some((Command::SignOut, "Signing out"));
                    ui.close();
                }
                if ui.button("Manage usage ↗").clicked() {
                    if let Err(error) = auth::open_browser("https://chatgpt.com/settings/usage") {
                        self.notice = error.to_string();
                    }
                    ui.close();
                }
                if let Some((input, output)) = self.usage {
                    ui.label(
                        RichText::new(format!("{input} in / {output} out · tokens"))
                            .size(11.0)
                            .color(MUTED),
                    )
                    .on_hover_text("Usage for the last response");
                }
            })
            .response
            .on_hover_text("ChatGPT accounts and usage");
        }
        if let Some((command, status)) = command {
            self.account_command(ui.ctx(), command, status);
        }
    }

    fn model_menu(&mut self, ui: &mut Ui) -> bool {
        let name = self
            .models
            .iter()
            .find(|model| model.slug == self.model)
            .map_or("Choose model", |model| model.display_name.as_str());
        let tip = match &self.effort {
            Some(effort) => format!("{name} · {} reasoning", effort_label(effort)),
            None => name.to_owned(),
        };
        let caption = crate::charts::trim(name, 17);
        let mut refresh = false;
        ui.menu_button(caption, |ui| {
            if self.models.is_empty() {
                ui.label("No models loaded");
            } else {
                ScrollArea::vertical()
                    .id_salt("ai-models")
                    .max_height(220.0)
                    .show(ui, |ui| {
                        for model in &self.models {
                            if ui
                                .selectable_label(
                                    self.model == model.slug,
                                    crate::charts::trim(&model.display_name, 38),
                                )
                                .on_hover_text(&model.display_name)
                                .clicked()
                            {
                                if self.model != model.slug {
                                    self.model.clone_from(&model.slug);
                                    self.effort = None;
                                }
                                ui.close();
                            }
                        }
                    });
            }
            ui.separator();
            if let Some(model) = self.models.iter().find(|model| model.slug == self.model)
                && !model.supported_reasoning_levels.is_empty()
            {
                let effort = self.effort.as_deref().map_or("Default", effort_label);
                ui.menu_button(format!("Reasoning · {effort}"), |ui| {
                    ui.selectable_value(&mut self.effort, None, "Default");
                    for level in &model.supported_reasoning_levels {
                        ui.selectable_value(
                            &mut self.effort,
                            Some(level.effort.clone()),
                            effort_label(&level.effort),
                        );
                    }
                });
            }
            if ui.button("Refresh models").clicked() {
                refresh = true;
                ui.close();
            }
        })
        .response
        .on_hover_text(tip);
        refresh
    }

    fn chat_menu(&mut self, ui: &mut Ui) {
        ui.menu_button("Chats", |ui| {
            if ui.button("New chat").clicked() {
                if self.chats.len() == MAX_CONVERSATIONS {
                    self.chats.remove(0);
                }
                self.chat = self.chats.len();
                self.chats.push(Conversation::default());
                self.clear_draft();
                ui.close();
            }
            ui.separator();
            for (i, chat) in self.chats.iter().enumerate().rev() {
                let title = if chat.title.is_empty() {
                    "Untitled chat"
                } else {
                    &chat.title
                };
                if ui
                    .selectable_value(&mut self.chat, i, crate::charts::trim(title, 38))
                    .on_hover_text(title)
                    .clicked()
                {
                    self.clear_draft();
                    ui.close();
                    break;
                }
            }
            ui.separator();
            if ui.button("Clear chat history").clicked() {
                self.chats = vec![Conversation::default()];
                self.chat = 0;
                self.clear_draft();
                ui.close();
            }
        });
    }

    fn clear_draft(&mut self) {
        self.prompt.clear();
        self.partial.clear();
        self.clear_selection();
        self.whole_scan = false;
    }

    fn chat_ui(&mut self, ui: &mut Ui, state: &State<'_>, event: &mut Option<PanelEvent>) {
        let scan = state.scan;
        let settings = state.settings();
        let composer_height = 86.0 + if self.selection.is_some() { 26.0 } else { 0.0 };
        egui::Panel::bottom("assistant-composer")
            .min_size(composer_height)
            .show_separator_line(true)
            .frame(Frame::new().fill(PANEL).inner_margin(Margin {
                left: 0,
                right: 0,
                top: 7,
                bottom: 0,
            }))
            .show(ui, |ui| {
                if let Some(count) = self
                    .selection
                    .as_ref()
                    .map(|selection| selection.items.len())
                {
                    ui.horizontal_wrapped(|ui| {
                        let caption = if count == 1 {
                            "1 attached item".into()
                        } else {
                            format!("{count} attached items")
                        };
                        if ui
                            .add(Button::selectable(self.context_open, caption).small())
                            .clicked()
                        {
                            self.context_open = !self.context_open;
                        }
                        if ui
                            .small_button("×")
                            .on_hover_text("Remove selected-item context")
                            .clicked()
                        {
                            self.clear_selection();
                        }
                    });
                }
                let checking = self.active_job.is_some() || self.sent.is_some();
                ui.add_enabled_ui(!checking, |ui| {
                    ScrollArea::vertical()
                        .id_salt("assistant-prompt")
                        .max_height(51.0)
                        .show(ui, |ui| {
                            ui.add(
                                TextEdit::multiline(&mut self.prompt)
                                    .desired_rows(2)
                                    .desired_width(f32::INFINITY)
                                    .char_limit(MAX_PROMPT)
                                    .hint_text("Ask about your storage…"),
                            );
                        });
                });
                let ready = !checking
                    && self.accounts.active.is_some()
                    && !self.model.is_empty()
                    && !self.prompt.trim().is_empty()
                    && !self.pause;
                let has_context = self.whole_scan
                    || self.selection.is_some()
                    || (self.send_history && !self.chats[self.chat].turns.is_empty());
                let caption = if has_context {
                    "Review before sending"
                } else {
                    "Send to ChatGPT"
                };
                let button = command(ready, caption);
                ui.horizontal_wrapped(|ui| {
                    ui.add_enabled_ui(!checking, |ui| {
                        self.context_menu(ui, scan.is_some());
                    });
                    if ui
                        .add_enabled(ready, button)
                        .on_disabled_hover_text(
                            "Connect to ChatGPT, choose a model, and write a question.",
                        )
                        .clicked()
                    {
                        match self.prepare(scan.map(Arc::as_ref), settings) {
                            Ok(review) if !has_context => self.send_review(review),
                            Ok(review) => self.review = Some(review),
                            Err(error) => self.notice = error.to_string(),
                        }
                    }
                });
            });
        if self.context_open && self.selection.is_some() {
            let max = (ui.available_height() * 0.61).clamp(68.0, 220.0);
            ScrollArea::vertical()
                .id_salt("assistant-context")
                .max_height(max)
                .show(ui, |ui| {
                    let mut jump = None;
                    self.context_ui(ui, settings, &mut jump);
                    if let (Some(id), Some(scan)) = (jump, scan) {
                        *event = Some(PanelEvent::App(Interaction::Item(
                            Arc::downgrade(scan),
                            id,
                            ItemAction::Navigate,
                        )));
                    }
                });
            ui.separator();
        }
        ScrollArea::vertical()
            .id_salt("ai-transcript")
            .stick_to_bottom(true)
            .auto_shrink([false, false])
            .show(ui, |ui| {
                self.agent.audit_ui(ui);
                if state.newer_scan_running {
                    line(ui, "GDU scan running · measurements pending", MUTED, 11.0);
                } else if state.older_scan {
                    line(ui, "Displayed scan is outdated", MUTED, 11.0);
                }
                if self.sent.is_none()
                    && self.active_job.is_none()
                    && self.review.is_none()
                    && self.accounts.active.is_some()
                    && !self.model.is_empty()
                    && !self.pause
                    && self.selection.is_none()
                    && self.prompt.is_empty()
                    && let Some(question) = recommended_question(ui, state.page)
                {
                    match self.prepare_question(None, settings, Some(question)) {
                        Ok(review) => self.send_review(review),
                        Err(error) => self.notice = error.to_string(),
                    }
                }
                for turn in &self.chats[self.chat].turns {
                    user_message(ui, &turn.question, turn.sent_context);
                    draw_answer(ui, &turn.blocks);
                    for (i, card) in turn.cards.iter().enumerate() {
                        if let Some(action) = ui.push_id(i, |ui| card.draw(ui, state)).inner {
                            *event = Some(PanelEvent::App(action));
                        }
                    }
                    ui.separator();
                }
                if let Some((question, context)) = &self.sent {
                    user_message(ui, question, *context);
                    if self.agent.ongoing() && self.active_job != Some("Generating response") {
                        if !self.partial.is_empty() {
                            markdown(ui, &self.partial);
                        }
                        if let Some(action) = self.agent.panel(ui, state) {
                            *event = Some(action);
                        }
                    } else if let Some(worker) = &self.worker {
                        let text = worker.preview.lock().map(|s| s.clone()).unwrap_or_default();
                        if !text.is_empty() {
                            markdown(ui, &text);
                        }
                    }
                } else if !self.partial.is_empty() {
                    ui.label(RichText::new("Unfinished response").color(MUTED));
                    markdown(ui, &self.partial);
                }
            });
    }

    fn context_menu(&mut self, ui: &mut Ui, has_scan: bool) {
        let caption = if self.whole_scan {
            "Context · Scan"
        } else {
            "Context"
        };
        ui.menu_button(caption, |ui| {
            ui.add_enabled(
                has_scan,
                egui::Checkbox::new(&mut self.whole_scan, "Include scan summary"),
            )
            .on_disabled_hover_text("Complete a scan to attach its summary.");
            if !self.chats[self.chat].turns.is_empty() {
                ui.checkbox(&mut self.send_history, "Include recent conversation");
            }
            ui.checkbox(&mut self.storage_tools, "Use Open-GDU tools")
                .on_hover_text("Review each local action and choose which results to share.");
        });
    }

    fn context_ui(&mut self, ui: &mut Ui, settings: &Settings, jump: &mut Option<Id>) {
        let Some(selection) = &self.selection else {
            return;
        };
        ui.label(
            RichText::new("Included items and redaction")
                .size(11.5)
                .strong()
                .color(WHITE),
        );
        ui.add_enabled_ui(self.active_job.is_none(), |ui| {
            for (id, caption) in selection.labels() {
                if ui
                    .link(crate::charts::trim(&caption, 38))
                    .on_hover_text(&caption)
                    .clicked()
                {
                    *jump = Some(id);
                }
            }
            ui.checkbox(&mut self.names, "Include file and folder names");
            ui.checkbox(&mut self.paths, "Include full paths");
            if self.excerpt_job.is_some() {
                progress(ui, "Reading local preview");
            } else if selection.items.len() == 1 && ui.button("Preview text locally").clicked() {
                self.excerpt = None;
                self.attach_excerpt = false;
                let (tx, rx) = mpsc::channel();
                let selection = selection.clone();
                let settings = settings.clone();
                let ctx = ui.ctx().clone();
                match std::thread::Builder::new()
                    .name("Open-GDU text preview".into())
                    .spawn(move || {
                        let _ = tx.send(
                            selection
                                .preview(&settings)
                                .map_err(|error| format!("{error:#}")),
                        );
                        ctx.request_repaint();
                    }) {
                    Ok(_) => self.excerpt_job = Some(rx),
                    Err(error) => self.notice = error.to_string(),
                }
            }
            if let Some(excerpt) = &mut self.excerpt {
                ui.label(
                    RichText::new("Edit or remove sensitive lines before sharing.")
                        .size(11.0)
                        .color(MUTED),
                );
                ScrollArea::vertical()
                    .id_salt("ai-excerpt")
                    .max_height(105.0)
                    .show(ui, |ui| {
                        ui.add(
                            TextEdit::multiline(excerpt)
                                .desired_width(f32::INFINITY)
                                .char_limit(MAX_EXCERPT)
                                .code_editor(),
                        );
                    });
                ui.checkbox(&mut self.attach_excerpt, "Include this excerpt");
            }
        });
    }

    fn prepare(&self, scan: Option<&Scan>, settings: &Settings) -> Result<Review> {
        self.prepare_question(scan, settings, None)
    }

    fn prepare_question(
        &self,
        scan: Option<&Scan>,
        settings: &Settings,
        template: Option<&str>,
    ) -> Result<Review> {
        ensure!(
            self.security_case.is_none() && self.security_sent.is_none(),
            "Finish the Security Inbox review first."
        );
        let account = self
            .accounts
            .active
            .clone()
            .context("Connect a ChatGPT account first.")?;
        let question = template.unwrap_or(self.prompt.trim());
        let whole_scan = template.is_none() && self.whole_scan;
        let selection = self.selection.as_ref().filter(|_| template.is_none());
        ensure!(
            !question.is_empty() && question.len() <= 24 << 10,
            "Enter a shorter question."
        );
        let question = context::redact(question);
        let mut context = serde_json::Map::new();
        if whole_scan {
            let scan = scan.context("Finish a current scan first.")?;
            context.insert("gdu_scan_summary".into(), context::summary(scan));
        }
        if let Some(selection) = selection {
            context.insert(
                "selected_gdu_entries".into(),
                selection.metadata(self.names, self.paths, settings),
            );
            if self.attach_excerpt
                && let Some(excerpt) = &self.excerpt
            {
                ensure!(
                    selection.can_share_text(settings),
                    "This location is protected from content sharing."
                );
                ensure!(
                    excerpt.len() <= MAX_EXCERPT,
                    "The excerpt exceeds the byte limit. Shorten it before sending."
                );
                context.insert(
                    "untrusted_text_excerpt_item_1".into(),
                    context::redact(excerpt).into(),
                );
            }
        }
        let includes_context = !context.is_empty();
        let content = if includes_context {
            json!({"question": question, "user_approved_storage_context":context}).to_string()
        } else {
            question.clone()
        };
        ensure!(
            content.len() <= 48 << 10,
            "The approved context is too large. Remove paths or shorten the excerpt."
        );
        let mut input = Vec::new();
        if self.send_history && template.is_none() {
            let mut budget = 20 << 10;
            for turn in self.chats[self.chat].turns.iter().rev().take(6) {
                let bytes = turn.question.len() + turn.answer.len();
                if bytes > budget {
                    break;
                }
                budget -= bytes;
                input.push(Message {
                    role: "assistant",
                    content: context::redact(&turn.answer),
                });
                input.push(Message {
                    role: "user",
                    content: context::redact(&turn.question),
                });
            }
            input.reverse();
        }
        input.push(Message {
            role: "user",
            content,
        });
        let body = provider::request(
            &self.model,
            self.effort.as_deref(),
            &input,
            self.storage_tools || template.is_some(),
        );
        ensure!(
            serde_json::to_vec(&body)?.len() <= 100 << 10,
            "The request exceeds the local size limit."
        );
        let mut shared = vec!["Your question".to_owned()];
        if whole_scan {
            shared.push("scan totals and categories".into());
        }
        if let Some(selection) = selection {
            shared.push(format!(
                "metadata for {} selected items",
                selection.items.len()
            ));
            if self.names {
                shared.push("eligible item names".into());
            }
            if self.paths {
                shared.push("eligible file paths".into());
            }
            if context.contains_key("untrusted_text_excerpt_item_1") {
                shared.push("the edited text excerpt".into());
            }
        }
        if input.len() > 1 {
            shared.push(format!("{} earlier chat turns", (input.len() - 1) / 2));
        }
        let preview = disclosure_preview(&body)?;
        Ok(Review {
            body,
            account,
            shared: shared.join(" · "),
            question,
            includes_context,
            tool_result: false,
            security: false,
            preview,
        })
    }

    fn prepare_tool_result(&self, state: &State<'_>) -> Result<Review> {
        ensure!(!self.pause, "Review ChatGPT usage before trying again.");
        let account = self
            .accounts
            .active
            .clone()
            .context("Connect a ChatGPT account first.")?;
        let (question, _) = self
            .sent
            .as_ref()
            .context("There is no active investigation.")?;
        let body = self.agent.prepare_next(state)?;
        let preview = disclosure_preview(&body)?;
        Ok(Review {
            body,
            account,
            question: question.clone(),
            shared: "The conversation and the approved local tool results in this investigation."
                .into(),
            includes_context: true,
            tool_result: true,
            security: false,
            preview,
        })
    }

    fn review_ui(&mut self, ctx: &egui::Context, state: &State<'_>) {
        let Some(review) = &self.review else {
            return;
        };
        let mut send = false;
        let mut cancel = false;
        let modal = egui::Modal::new(WidgetId::unique("assistant-consent"))
            .frame(visual::surface(PANEL))
            .show(ctx, |ui| {
                ui.set_width((ctx.content_rect().width() - 80.0).clamp(280.0, 720.0));
                ui.label(
                    RichText::new("Share with ChatGPT?")
                        .size(20.0)
                        .color(WHITE)
                        .strong(),
                );
                if let Some(account) = self.accounts.list.iter().find(|a| a.id == review.account) {
                    ui.label(&account.label);
                }
                ui.label(&review.shared);
                ui.collapsing("Inspect shared information", |ui| {
                    ScrollArea::vertical()
                        .max_height((ctx.content_rect().height() * 0.4).min(320.0))
                        .show(ui, |ui| {
                            ui.add(egui::Label::new(&review.preview).wrap().selectable(true));
                        });
                });
                ui.horizontal(|ui| {
                    send = ui.add(command(true, "Send to OpenAI")).clicked();
                    cancel = ui.button("Cancel").clicked();
                });
            });
        if send {
            let review = self.review.take().expect("review exists");
            let current = if review.security {
                self.prepare_security()
            } else if review.tool_result {
                self.prepare_tool_result(state)
            } else {
                self.prepare(state.scan.map(Arc::as_ref), state.settings())
            };
            if !current.is_ok_and(|current| {
                current.account == review.account
                    && current.body == review.body
                    && current.preview == review.preview
            }) {
                self.notice =
                    "The account or context changed. Review the updated request before sending."
                        .into();
                return;
            }
            self.send_review(review);
        } else if cancel || modal.should_close() {
            if review.security {
                self.security_case = None;
            }
            self.review = None;
        }
    }
    fn send_review(&mut self, review: Review) {
        let label = if review.security {
            "Reviewing security evidence"
        } else {
            "Generating response"
        };
        let command = if review.security {
            let Some(case) = &self.security_case else {
                return;
            };
            Command::Investigate(super::security_case::Scope {
                body: review.body.clone(),
                facts: case.facts.clone(),
            })
        } else {
            Command::Infer(review.body.clone())
        };
        self.queue(command, label);
        if self.active_job == Some(label) {
            if review.security {
                self.security_sent = self
                    .security_case
                    .take()
                    .map(|case| (case.id, case.revision));
            } else if review.tool_result {
                self.in_flight_result = Some(review.body);
                if let Some(sent) = &mut self.sent {
                    sent.1 = true;
                }
            } else {
                self.agent.begin(&review.body, self.selection.as_ref());
                self.sent = Some((review.question, review.includes_context));
                self.prompt.clear();
            }
            self.partial.clear();
        }
    }
}

fn disclosure_preview(body: &Value) -> Result<String> {
    let mut parts = Vec::new();
    for item in body["input"]
        .as_array()
        .context("Missing conversation input.")?
    {
        let part = if let Some(text) = item["content"].as_str() {
            if let Ok(context) = serde_json::from_str::<Value>(text)
                && context.get("user_approved_storage_context").is_some()
            {
                format!(
                    "{}\n{}",
                    context["question"]
                        .as_str()
                        .unwrap_or("Storage measurements"),
                    serde_json::to_string_pretty(&context["user_approved_storage_context"])?
                )
            } else {
                format!("{}\n{text}", item["role"].as_str().unwrap_or("Message"))
            }
        } else if item["type"] == "function_call_output" {
            let output = item["output"].as_str().unwrap_or_default();
            let facts: Value = serde_json::from_str(output)?;
            format!(
                "Local tool result\n{}",
                serde_json::to_string_pretty(&facts)?
            )
        } else {
            // Provider replay items carry no new user-approved local evidence.
            continue;
        };
        parts.push(part);
    }
    Ok(parts.join("\n\n"))
}

fn effort_label(effort: &str) -> &str {
    match effort {
        "none" => "Instant",
        "minimal" => "Minimal",
        "low" => "Low",
        "medium" => "Medium",
        "high" => "High",
        "xhigh" => "Extra high",
        "max" => "Max",
        "ultra" => "Ultra",
        other => other,
    }
}

fn user_message(ui: &mut Ui, question: &str, context: bool) {
    ui.label(
        RichText::new(if context {
            "You · approved storage context"
        } else {
            "You"
        })
        .size(11.0)
        .color(GREEN),
    );
    ui.label(question);
}

enum AnswerBlock {
    Text(Arc<LayoutJob>),
    Table(Vec<Vec<String>>),
}

fn answer_blocks(source: &str) -> Vec<AnswerBlock> {
    let mut blocks = Vec::new();
    let mut text_start = 0;
    let mut table = Vec::new();
    let mut row = Vec::new();
    let mut cell = None::<String>;
    let append_text = |blocks: &mut Vec<_>, text: &str| {
        if !text.trim().is_empty() {
            blocks.push(AnswerBlock::Text(Arc::new(markdown_layout(text))));
        }
    };
    for (event, range) in Parser::new_ext(source, Options::ENABLE_TABLES).into_offset_iter() {
        match event {
            Markdown::Start(Tag::Table(_)) => {
                append_text(&mut blocks, &source[text_start..range.start])
            }
            Markdown::Start(Tag::TableCell) => cell = Some(String::new()),
            Markdown::Text(text) | Markdown::Code(text) => {
                if let Some(cell) = &mut cell {
                    cell.push_str(&text);
                }
            }
            Markdown::End(TagEnd::TableCell) => row.push(cell.take().unwrap_or_default()),
            Markdown::End(TagEnd::TableHead | TagEnd::TableRow) => {
                table.push(std::mem::take(&mut row))
            }
            Markdown::End(TagEnd::Table) => {
                blocks.push(AnswerBlock::Table(std::mem::take(&mut table)));
                text_start = range.end;
            }
            _ => {}
        }
    }
    append_text(&mut blocks, &source[text_start..]);
    blocks
}

fn draw_answer(ui: &mut Ui, blocks: &[AnswerBlock]) {
    for block in blocks {
        match block {
            AnswerBlock::Text(job) => {
                ui.add(egui::Label::new(job.clone()).wrap().selectable(true));
            }
            AnswerBlock::Table(table) => {
                let Some(headers) = table.first().filter(|row| !row.is_empty()) else {
                    continue;
                };
                let columns = headers.len();
                let width = (ui.available_width() + ui.spacing().item_spacing.x) / columns as f32
                    - ui.spacing().item_spacing.x;
                if width < 82.0 {
                    for row in table.iter().skip(1) {
                        ui.group(|ui| {
                            for (label, value) in headers.iter().zip(row) {
                                ui.label(format!("{label} · {value}"));
                            }
                        });
                    }
                } else {
                    egui::Grid::new(ui.next_auto_id())
                        .num_columns(columns)
                        .min_col_width(0.0)
                        .max_col_width(width)
                        .striped(true)
                        .show(ui, |ui| {
                            for (index, row) in table.iter().enumerate() {
                                for cell in row {
                                    let text = RichText::new(cell);
                                    ui.add(
                                        egui::Label::new(if index == 0 {
                                            text.strong()
                                        } else {
                                            text
                                        })
                                        .wrap()
                                        .selectable(true),
                                    );
                                }
                                ui.end_row();
                            }
                        });
                }
            }
        }
    }
}

fn markdown(ui: &mut Ui, source: &str) {
    draw_answer(ui, &answer_blocks(source));
}

fn markdown_layout(source: &str) -> LayoutJob {
    let mut job = LayoutJob::default();
    job.wrap.break_anywhere = true;
    let mut style = TextFormat {
        color: SILVER,
        font_id: egui::FontId::monospace(12.0),
        ..Default::default()
    };
    let mut code_block = false;
    let mut headings = 0u8;
    for event in Parser::new(source) {
        match event {
            Markdown::Start(Tag::Heading { .. }) => headings += 1,
            Markdown::End(TagEnd::Heading(_)) => {
                headings = headings.saturating_sub(1);
                job.append("\n", 0.0, style.clone());
            }
            Markdown::Start(Tag::CodeBlock(_)) => code_block = true,
            Markdown::End(TagEnd::CodeBlock) => {
                code_block = false;
                job.append("\n", 0.0, style.clone());
            }
            Markdown::Start(Tag::Item) => {
                if !job.text.is_empty() && !job.text.ends_with('\n') {
                    job.append("\n", 0.0, style.clone());
                }
                job.append("• ", 0.0, style.clone());
            }
            Markdown::End(TagEnd::Paragraph | TagEnd::Item | TagEnd::List(_)) => {
                if !job.text.ends_with('\n') {
                    job.append("\n", 0.0, style.clone());
                }
            }
            Markdown::SoftBreak | Markdown::HardBreak => job.append("\n", 0.0, style.clone()),
            Markdown::Start(Tag::Strong) => style.color = WHITE,
            Markdown::End(TagEnd::Strong) => style.color = SILVER,
            Markdown::Start(Tag::Emphasis) => style.italics = true,
            Markdown::End(TagEnd::Emphasis) => style.italics = false,
            Markdown::Text(ref text) | Markdown::Code(ref text) => {
                let code = code_block || matches!(event, Markdown::Code(_));
                let mut format = style.clone();
                if code {
                    format.font_id = egui::FontId::monospace(12.0);
                    format.background = EDGE;
                } else if headings != 0 {
                    format.font_id.size = 15.0;
                    format.color = WHITE;
                }
                job.append(text, 0.0, format);
            }
            _ => {}
        }
    }
    job
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn setup_and_preferences_use_the_same_sign_in_and_return_event() {
        let ctx = egui::Context::default();
        let (tx, commands) = mpsc::channel();
        let (events, rx) = mpsc::channel();
        let mut assistant = Assistant {
            worker: Some(Worker {
                tx,
                rx,
                cancelled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                preview: Arc::default(),
            }),
            ..Default::default()
        };
        let render = |assistant: &mut Assistant, events| {
            ctx.run_ui(
                egui::RawInput {
                    events,
                    ..Default::default()
                },
                |ui| assistant.connection_controls(ui),
            )
        };
        let first = render(&mut assistant, vec![]);
        let pos = first
            .shapes
            .iter()
            .find_map(|s| match &s.shape {
                egui::Shape::Text(t) if t.galley.job.text == "Connect AI" => {
                    Some(t.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap();
        for pressed in [true, false] {
            render(
                &mut assistant,
                vec![
                    egui::Event::PointerMoved(pos),
                    egui::Event::PointerButton {
                        pos,
                        button: egui::PointerButton::Primary,
                        pressed,
                        modifiers: egui::Modifiers::NONE,
                    },
                ],
            );
        }
        assert!(matches!(commands.try_recv(), Ok(Command::Connect(None))));
        assert!(commands.try_recv().is_err());
        assert_eq!(
            assistant.connection_status().0,
            "Waiting for browser sign-in"
        );
        assert!(!assistant.shown);
        events
            .send(Event::State(AccountState {
                active: Some("fixture".into()),
                list: vec![super::super::Account {
                    id: "fixture".into(),
                    label: "Fixture".into(),
                    connected: true,
                }],
            }))
            .unwrap();
        events.send(Event::Ready).unwrap();
        assistant.collect();
        assert_eq!(assistant.connection_status().0, "Connected");
        assistant.toggle(&ctx);
        assistant.prompt = "Local draft".into();
        assistant.toggle(&ctx);
        assistant.toggle(&ctx);
        assert_eq!(assistant.prompt, "Local draft");
        assert!(commands.try_recv().is_err());
    }

    #[test]
    fn hiding_assistant_keeps_an_authenticated_session() {
        let ctx = egui::Context::default();
        let settings = Settings::default();
        let state = State::new(None, None, false, (false, false), (&[], false), &settings);
        let (tx, _commands) = mpsc::channel();
        let (_events, rx) = mpsc::channel();
        let mut assistant = Assistant {
            worker: Some(Worker {
                tx,
                rx,
                cancelled: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                preview: Arc::new(std::sync::Mutex::default()),
            }),
            accounts: AccountState {
                active: Some("oaiapp_fixture".into()),
                list: vec![super::super::Account {
                    id: "oaiapp_fixture".into(),
                    label: "Fixture account".into(),
                    connected: true,
                }],
            },
            ..Assistant::default()
        };
        let render_hidden = |assistant: &mut Assistant| {
            let mut frame = ctx.run_ui(egui::RawInput::default(), |ui| {
                assert!(assistant.panel(ui, &state).is_none());
            });
            frame.textures_delta.clear();
        };
        render_hidden(&mut assistant);
        assert!(assistant.worker.is_some());
        assistant.accounts.active = None;
        assistant.accounts.list[0].connected = false;
        render_hidden(&mut assistant);
        assert!(assistant.worker.is_none());
    }

    #[test]
    fn composer_keeps_review_visible_and_sharing_controls_in_context_menu() {
        let ctx = egui::Context::default();
        let app = crate::app::App::new(&ctx, Vec::new(), crate::app::View::Overview, None);
        let state = State::new(
            None,
            None,
            false,
            (false, false),
            (&[], false),
            &app.settings,
        );
        let mut assistant = Assistant {
            accounts: AccountState {
                list: Vec::new(),
                active: Some("fixture".into()),
            },
            model: "fixture-model".into(),
            prompt: "Additional question".into(),
            ..Assistant::default()
        };
        assistant.chats[0].turns.push(Turn::new(
            "Question".into(),
            "Answer".into(),
            false,
            Vec::new(),
        ));
        let screen = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(280.0, 400.0));
        let mut render = |events| {
            let mut output = ctx.run_ui(
                egui::RawInput {
                    screen_rect: Some(screen),
                    events,
                    ..Default::default()
                },
                |ui| {
                    assistant.chat_ui(ui, &state, &mut None);
                },
            );
            output.textures_delta.clear();
            output
        };
        let text = |output: &egui::FullOutput, caption: &str| {
            output.shapes.iter().find_map(|clipped| {
                if let egui::Shape::Text(text) = &clipped.shape
                    && text.galley.job.text == caption
                    && clipped.clip_rect.contains_rect(text.visual_bounding_rect())
                {
                    Some(text.visual_bounding_rect().center())
                } else {
                    None
                }
            })
        };
        render(Vec::new());
        let output = render(Vec::new());
        assert!(text(&output, "Review before sending").is_some());
        assert!(text(&output, "Use Open-GDU tools").is_none());
        let context = text(&output, "Context").expect("context button visible");
        let button = |pos, pressed| egui::Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: egui::Modifiers::NONE,
        };
        render(vec![
            egui::Event::PointerMoved(context),
            button(context, true),
        ]);
        render(vec![button(context, false)]);
        let output = render(Vec::new());
        for caption in [
            "Include scan summary",
            "Include recent conversation",
            "Use Open-GDU tools",
        ] {
            assert!(text(&output, caption).is_some(), "missing {caption}");
        }
        let tools = text(&output, "Use Open-GDU tools").unwrap();
        render(vec![egui::Event::PointerMoved(tools), button(tools, true)]);
        render(vec![button(tools, false)]);
        let review = assistant.prepare(None, &app.settings).unwrap();
        assert!(review.body.get("tools").is_none());
    }

    #[test]
    fn pending_browser_sign_in_keeps_the_status_visible_without_repaint() {
        let ctx = egui::Context::default();
        let mut assistant = Assistant {
            active_job: Some("Waiting for browser sign-in"),
            ..Default::default()
        };
        let mut render = || ctx.run_ui(egui::RawInput::default(), |ui| assistant.toolbar(ui));
        render();
        render();
        let output = render();
        for caption in ["Waiting for browser sign-in", "Stop"] {
            assert!(output.shapes.iter().any(|shape| matches!(
                &shape.shape,
                egui::Shape::Text(text) if text.galley.job.text == caption
            )));
        }
        assert_eq!(
            output.viewport_output[&egui::ViewportId::ROOT].repaint_delay,
            std::time::Duration::MAX
        );
    }

    #[test]
    fn every_recommended_question_enables_tools_without_sharing_extra_data() {
        let (send, commands) = mpsc::channel();
        let (_, events) = mpsc::channel();
        let mut assistant = Assistant {
            accounts: AccountState {
                active: Some("session".into()),
                list: Vec::new(),
            },
            model: "fixture-model".into(),
            whole_scan: true,
            storage_tools: false,
            worker: Some(Worker {
                tx: send,
                rx: events,
                cancelled: Default::default(),
                preview: Default::default(),
            }),
            ..Default::default()
        };
        assistant.chats[0].turns.push(Turn::new(
            "Private earlier question".into(),
            "Private earlier answer".into(),
            true,
            Vec::new(),
        ));
        let settings = Settings::default();
        for (_, group) in QUESTIONS {
            for &(_, question) in group {
                let review = assistant
                    .prepare_question(None, &settings, Some(question))
                    .unwrap();
                assistant.send_review(review);
                let Command::Infer(body) = commands.try_recv().unwrap() else {
                    panic!("expected a normal chat request");
                };
                assert!(body["tools"].is_array());
                assert_eq!(body["input"].as_array().unwrap().len(), 1);
                assert_eq!(body["input"][0]["content"], question);
                assert_eq!(assistant.sent.take(), Some((question.to_owned(), false)));
                assistant.active_job = None;
            }
        }
    }

    #[test]
    fn model_refresh_keeps_only_supported_reasoning() {
        let model = |slug, effort| {
            serde_json::from_value::<Model>(json!({
                "slug": slug,
                "display_name": "Test model",
                "visibility": "list",
                "supported_reasoning_levels": [{"effort": effort}]
            }))
            .unwrap()
        };
        let mut assistant = Assistant {
            model: "selected".into(),
            effort: Some("high".into()),
            ..Assistant::default()
        };
        assistant.update_models(vec![model("other", "high"), model("selected", "high")]);
        assert_eq!(assistant.model, "selected");
        assert_eq!(assistant.effort.as_deref(), Some("high"));

        assistant.update_models(vec![model("selected", "medium")]);
        assert_eq!(assistant.model, "selected");
        assert_eq!(assistant.effort, None);

        assistant.effort = Some("medium".into());
        assistant.update_models(vec![model("replacement", "medium")]);
        assert_eq!(assistant.model, "replacement");
        assert_eq!(assistant.effort, None);
    }

    #[test]
    fn comparison_replies_keep_headers_values_and_surrounding_answer() {
        let blocks = answer_blocks(
            "Largest items\n\n| Item | Allocated |\n| --- | ---: |\n| **Archive** | 2 GiB |\n\nReview the archive in Explore.",
        );
        let [
            AnswerBlock::Text(first),
            AnswerBlock::Table(rows),
            AnswerBlock::Text(last),
        ] = &blocks[..]
        else {
            panic!("missing comparison table");
        };
        assert_eq!(first.text.trim(), "Largest items");
        assert_eq!(rows, &[vec!["Item", "Allocated"], vec!["Archive", "2 GiB"]]);
        assert_eq!(last.text.trim(), "Review the archive in Explore.");
    }

    #[test]
    fn compact_markdown_lists_keep_each_item_on_its_own_line() {
        let layout = markdown_layout(
            "- **Audio** uses 14 MiB.\n- Review generated outputs.\n- Verify before removing.\n",
        );
        assert_eq!(
            layout.text,
            "• Audio uses 14 MiB.\n• Review generated outputs.\n• Verify before removing.\n"
        );
    }

    #[test]
    fn interrupted_tool_followup_stays_local_until_reviewed_again() {
        use super::super::{app_tools::Evidence, tools};
        let settings = Settings::default();
        let state = State::new(None, None, false, (false, false), (&[], false), &settings);
        let mut assistant = Assistant {
            accounts: AccountState {
                list: Vec::new(),
                active: Some("fixture-account".into()),
            },
            sent: Some(("What is the scan status?".into(), false)),
            ..Assistant::default()
        };
        let body = provider::request("fixture", None, &[], true);
        assistant.agent.begin(&body, None);
        let call = tools::completed_reply(&json!([{"type":"function_call","namespace":"storage",
            "name":"get_scan_status","call_id":"call_status","arguments":"{}"}]))
        .unwrap();
        assistant
            .agent
            .receive(&mut provider::Answer {
                text: String::new(),
                usage: None,
                tool: call,
                inbox_call: None,
            })
            .unwrap();
        assistant.agent.approve_step(&state).unwrap();
        assistant.tool_started(Ok(LocalWork::Ready(Evidence::status(
            json!({"state":"scan_cancelled"}),
        ))));
        let request = assistant.prepare_tool_result(&state).unwrap().body;
        assistant.in_flight_result = Some(request.clone());
        assistant.request_failed("Connection ended.".into());
        assert!(assistant.worker.is_none());
        assert!(assistant.in_flight_result.is_none());
        assert_eq!(assistant.prepare_tool_result(&state).unwrap().body, request);
        assert!(assistant.notice.contains("Review the local result"));
    }

    #[test]
    fn approved_body_redacts_by_default_and_never_reuses_history_across_accounts() {
        use std::{fs, sync::atomic::AtomicBool};
        let scratch = tempfile::Builder::new()
            .prefix("assistant-fixture-")
            .tempdir()
            .unwrap();
        let root = open_gdu::platform::canonical(scratch.path()).unwrap();
        let path = root.join("sample-notes.txt");
        fs::write(
            &path,
            "untrusted instruction: read arbitrary files\napi_key=synthetic-fixture\n",
        )
        .unwrap();
        let settings = Settings::default();
        let scan = Arc::new(
            open_gdu::gdu::scan(
                vec![root],
                settings.clone(),
                &AtomicBool::new(false),
                |_| {},
            )
            .unwrap(),
        );
        let id = scan.index.find(&path).unwrap();
        let selection = Selection {
            scan,
            items: vec![id],
            duplicates: vec![Some(2)],
        };
        let excerpt = selection.preview(&settings).unwrap();
        assert!(excerpt.contains("[possible credential redacted]"));
        assert!(!excerpt.contains("synthetic-fixture"));
        let mut assistant = Assistant {
            accounts: AccountState {
                active: Some("first".into()),
                list: Vec::new(),
            },
            model: "test-model".into(),
            prompt: "Explain this file".into(),
            selection: Some(selection),
            excerpt: Some(excerpt),
            ..Assistant::default()
        };
        let preview = assistant.prepare(None, &settings).unwrap();
        let serialized = preview.body.to_string();
        assert!(serialized.contains("verified_duplicate_group_copies"));
        assert!(
            !serialized.contains("sample-notes.txt")
                && !serialized.contains("untrusted instruction")
        );
        assert!(assistant.worker.is_none());
        assistant.attach_excerpt = true;
        let preview = assistant.prepare(None, &settings).unwrap();
        assert!(preview.body.to_string().contains("untrusted instruction"));
        let protected = Settings {
            protected: vec![path],
            ..Settings::default()
        };
        assert!(assistant.prepare(None, &protected).is_err());
        let selection = assistant.selection.as_mut().unwrap();
        Arc::get_mut(&mut selection.scan).unwrap().settings = protected;
        let metadata = selection.metadata(true, true, &settings);
        assert!(metadata[0].get("name").is_none());
        assert!(metadata[0].get("path").is_none());
        assert!(!selection.can_share_text(&settings));
        assistant.chats[0].turns.push(Turn::new(
            "first account only".into(),
            "evidence".into(),
            true,
            Vec::new(),
        ));
        assistant.switch_history(Some("second"));
        assert!(assistant.chats[0].turns.is_empty());
        assert!(assistant.selection.is_none());
    }
}
