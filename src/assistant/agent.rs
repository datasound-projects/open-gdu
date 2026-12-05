use super::{
    app_tools::{Evidence, Interaction, ItemAction, LocalWork, State},
    context::{self, Selection},
    provider::Answer,
    tools::{self, MAX_ROUNDS, References, ToolReply},
};
use crate::{
    app::Job,
    charts::{GREEN, MUTED, WHITE, trim},
    visual::{command, line, progress},
};
use anyhow::{Context, Result, ensure};
use eframe::egui::{self, ScrollArea, TextEdit, Ui};
use open_gdu::{
    gdu::Scan,
    model::{Id, now, size},
};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    sync::{Arc, Weak},
};

pub enum PanelEvent {
    App(Interaction),
    Review,
    Finish,
}

#[derive(Default)]
pub struct Agent {
    session: Option<Session>,
    audit: VecDeque<Audit>,
}

struct Session {
    body: Value,
    references: References,
    rounds: usize,
    seen: Vec<String>,
    task: Option<Task>,
    cards: Vec<Card>,
    include_names: bool,
    include_paths: bool,
}

struct Task {
    reply: Box<ToolReply>,
    work: Work,
}

enum Work {
    Proposed,
    Requested,
    Running(Job<Evidence>),
    Done(Evidence, Vec<(String, Id)>),
}

struct Audit {
    time: i64,
    tool: &'static str,
    outcome: &'static str,
}

pub struct Card {
    scan: Weak<Scan>,
    pub title: &'static str,
    pub refs: Vec<(String, Id)>,
}

impl Card {
    pub fn draw(&self, ui: &mut Ui, state: &State<'_>) -> Option<Interaction> {
        let current = state
            .scan
            .filter(|scan| self.scan.ptr_eq(&Arc::downgrade(scan)))?;
        let mut event = None;
        ui.collapsing(self.title, |ui| {
            for (reference, id) in &self.refs {
                ui.horizontal_wrapped(|ui| {
                    let title = format!("{reference} · {}", current.index.label(*id));
                    if ui.link(trim(&title, 35)).on_hover_text(&title).clicked() {
                        event = Some(Interaction::Item(
                            self.scan.clone(),
                            *id,
                            ItemAction::Navigate,
                        ));
                    }
                    ui.label(size(current.index.get(*id).a.allocated));
                    ui.menu_button("…", |ui| {
                        if ui.button("Preview").clicked() {
                            event = Some(Interaction::Item(
                                self.scan.clone(),
                                *id,
                                ItemAction::Preview,
                            ));
                            ui.close();
                        }
                        if ui.button("Reveal in Finder").clicked() {
                            event = Some(Interaction::Item(
                                self.scan.clone(),
                                *id,
                                ItemAction::Reveal,
                            ));
                            ui.close();
                        }
                    });
                });
            }
        });
        event
    }

    pub fn selected(selection: &Selection) -> Self {
        Self {
            scan: Arc::downgrade(&selection.scan),
            title: "Attached scan entries",
            refs: selection
                .items
                .iter()
                .enumerate()
                .map(|(i, &id)| (format!("item:{}", i + 1), id))
                .collect(),
        }
    }
}

impl Agent {
    pub fn begin(&mut self, body: &Value, selection: Option<&Selection>) {
        self.session = body.get("tools").is_some().then(|| Session {
            body: body.clone(),
            references: selection.map(References::selected).unwrap_or_default(),
            rounds: 0,
            seen: Vec::new(),
            task: None,
            cards: selection.map(Card::selected).into_iter().collect(),
            include_names: false,
            include_paths: false,
        });
    }

    pub fn take_cards(&mut self) -> Vec<Card> {
        self.session
            .take()
            .map_or_else(Vec::new, |session| session.cards)
    }

    pub fn ongoing(&self) -> bool {
        self.session.as_ref().is_some_and(|s| s.task.is_some())
    }

    pub fn receive(&mut self, answer: &mut Answer) -> Result<bool> {
        let Some(reply) = answer.tool.take() else {
            return Ok(false);
        };
        let session = self
            .session
            .as_mut()
            .context("This question did not enable Open-GDU functions.")?;
        ensure!(
            session.rounds < MAX_ROUNDS,
            "This investigation reached its five-tool limit. Ask another question to continue."
        );
        ensure!(
            !session.seen.contains(&reply.call.id),
            "ChatGPT repeated a function request. Ask a new question to continue."
        );
        session.seen.push(reply.call.id.clone());
        session.rounds += 1;
        session.task = Some(Task {
            reply,
            work: Work::Proposed,
        });
        Ok(true)
    }

    pub fn approve_step(&mut self, state: &State<'_>) -> Result<Interaction> {
        let task = self
            .session
            .as_mut()
            .and_then(|session| {
                session
                    .task
                    .as_mut()
                    .map(|task| (task, &session.references))
            })
            .context("There is no pending local operation.")?;
        let (task, references) = task;
        ensure!(
            matches!(task.work, Work::Proposed),
            "This step was already reviewed."
        );
        state.request_detail(&task.reply.call.tool, references)?;
        task.work = Work::Requested;
        Ok(Interaction::Tool(Box::new((
            task.reply.call.tool.clone(),
            references.clone(),
        ))))
    }

    pub fn continued(&mut self, body: Value) {
        if let Some(session) = &mut self.session {
            session.body = body;
            session.task = None;
        }
    }

    pub fn prepare_next(&self, state: &State<'_>) -> Result<Value> {
        let session = self
            .session
            .as_ref()
            .context("There is no active investigation.")?;
        let task = session
            .task
            .as_ref()
            .context("There is no completed local tool.")?;
        let Work::Done(evidence, bindings) = &task.work else {
            anyhow::bail!("Wait for the local tool to finish.");
        };
        let mut data = evidence.data.clone();
        if let Some(bound) = &evidence.scan {
            let source = bound
                .upgrade()
                .context("This result belongs to an older scan.")?;
            let scan = state
                .scan
                .filter(|scan| Arc::ptr_eq(scan, &source))
                .context(
                    "The scan changed after the tool ran. Keep the result local or ask again.",
                )?;
            let selection = Selection {
                scan: scan.clone(),
                items: bindings.iter().map(|&(_, id)| id).collect(),
                duplicates: Vec::new(),
            };
            ensure!(
                selection
                    .items
                    .iter()
                    .all(|&id| state.can_share_item(scan, id)),
                "A referenced item requires local security review. Use the redacted cybersecurity evidence."
            );
            if let Some(excerpt) = data["untrusted_text_excerpt"].as_str() {
                ensure!(
                    selection.can_share_text(state.settings()),
                    "This file can no longer be shared."
                );
                ensure!(
                    excerpt.len() <= context::MAX_EXCERPT,
                    "Shorten this excerpt before sharing."
                );
                data["untrusted_text_excerpt"] = context::redact(excerpt).into();
            }
            if !bindings.is_empty() {
                let mut entries = selection.metadata(
                    session.include_names,
                    session.include_paths,
                    state.settings(),
                );
                for (entry, (label, _)) in entries
                    .as_array_mut()
                    .expect("metadata array")
                    .iter_mut()
                    .zip(bindings)
                {
                    entry["item"] = label.as_str().into();
                }
                data["gdu_entries"] = entries;
            }
        } else {
            ensure!(
                !data.get("untrusted_text_excerpt").is_some() && bindings.is_empty(),
                "This result belongs to an older scan."
            );
        }
        tool_result_size(&data)?;
        let response = super::mcp::tool_result(&task.reply.call.id, data);
        tools::attach_output(
            &session.body,
            &task.reply,
            &response["result"]["structuredContent"],
        )
    }

    pub fn started(&mut self, outcome: Result<LocalWork>) -> Option<String> {
        let session = self.session.as_mut()?;
        let task = session.task.as_mut()?;
        if !matches!(task.work, Work::Requested) {
            return None;
        }
        let name = task.reply.call.tool.name();
        audit(&mut self.audit, name, "approved");
        match outcome {
            Ok(LocalWork::Ready(evidence)) => {
                session.finished(evidence);
                audit(&mut self.audit, name, "completed");
                None
            }
            Ok(LocalWork::Running(job)) => {
                task.work = Work::Running(job);
                None
            }
            Err(error) => {
                session.finished(Evidence::status(json!({"state":"unavailable","reason":"The app could not run the approved operation."})));
                audit(&mut self.audit, name, "unavailable");
                Some(error.to_string())
            }
        }
    }

    pub fn poll(&mut self) -> Option<String> {
        let session = self.session.as_mut()?;
        let task = session.task.as_mut()?;
        let Work::Running(job) = &mut task.work else {
            return None;
        };
        let outcome = job.poll()?;
        let name = task.reply.call.tool.name();
        match outcome {
            Ok(evidence) => {
                session.finished(evidence);
                audit(&mut self.audit, name, "completed");
                None
            }
            Err(error) => {
                session.finished(Evidence::status(json!({"state":"unavailable","reason":"The local read stopped or could not finish."})));
                audit(&mut self.audit, name, "stopped");
                Some(error)
            }
        }
    }

    pub fn audit_ui(&self, ui: &mut Ui) {
        if !self.audit.is_empty() {
            ui.menu_button("Tool activity", |ui| {
                ui.label("This session · UTC · local only");
                for record in self.audit.iter().rev().take(16) {
                    ui.label(format!(
                        "{} · {} · {}",
                        time::OffsetDateTime::from_unix_timestamp(record.time)
                            .map(|date| date.time().to_string())
                            .unwrap_or_default(),
                        record.tool,
                        record.outcome
                    ));
                }
            });
        }
    }

    pub fn panel(&mut self, ui: &mut Ui, state: &State<'_>) -> Option<PanelEvent> {
        let session = self.session.as_mut()?;
        let task = session.task.as_mut()?;
        let mut event = None;
        let mut decline = false;
        let mut approve = false;
        ui.separator();
        line(ui, task.reply.call.tool.title(), WHITE, 12.5);
        match &mut task.work {
            Work::Proposed => {
                let detail = state.request_detail(&task.reply.call.tool, &session.references);
                ui.label(
                    detail
                        .as_deref()
                        .unwrap_or("This action is currently unavailable."),
                );
                if let Err(error) = &detail {
                    ui.label(egui::RichText::new(error.to_string()).color(MUTED));
                }
                ui.horizontal_wrapped(|ui| {
                    approve = ui
                        .add_enabled(detail.is_ok(), command(true, "Run locally"))
                        .clicked();
                    decline = ui.button("Skip step").clicked();
                    if ui
                        .button("End")
                        .on_hover_text("End this investigation")
                        .clicked()
                    {
                        event = Some(PanelEvent::Finish);
                    }
                });
            }
            Work::Requested => progress(ui, "Preparing the local operation"),
            Work::Running(job) => {
                ui.horizontal_wrapped(|ui| {
                    progress(ui, &job.label);
                    if ui.button("Stop local tool").clicked() {
                        job.cancel();
                    }
                });
            }
            Work::Done(evidence, bindings) => {
                ui.label(egui::RichText::new("Local result · ready for review").color(GREEN));
                if !bindings.is_empty() || evidence.data["untrusted_text_excerpt"].is_string() {
                    ScrollArea::vertical()
                        .id_salt("assistant-tool-result")
                        .max_height(188.0)
                        .show(ui, |ui| {
                            if let Some(card) = session.cards.last()
                                && card.refs == *bindings
                                && let Some(action) = card.draw(ui, state)
                            {
                                event = Some(PanelEvent::App(action));
                            }
                            if evidence.proposal && !bindings.is_empty() {
                                ui.horizontal_wrapped(|ui| {
                                    let bound = || {
                                        evidence.scan.as_ref().expect("indexed proposal").clone()
                                    };
                                    if ui.button("Add to manual selection").clicked() {
                                        event = Some(PanelEvent::App(Interaction::Select(
                                            bound(),
                                            evidence.ids.clone(),
                                        )));
                                    }
                                    if ui.button("Add to Cleanup Basket").clicked() {
                                        event = Some(PanelEvent::App(Interaction::AddToBasket(
                                            bound(),
                                            evidence.ids.clone(),
                                        )));
                                    }
                                });
                            }
                            ui.checkbox(&mut session.include_names, "Share item names");
                            ui.checkbox(&mut session.include_paths, "Share full paths");
                            if let Some(excerpt) = evidence.data["untrusted_text_excerpt"].as_str()
                            {
                                let mut text = excerpt.to_owned();
                                ui.label("Edit this excerpt before sharing.");
                                if ui
                                    .add(
                                        TextEdit::multiline(&mut text)
                                            .code_editor()
                                            .desired_rows(4)
                                            .desired_width(f32::INFINITY)
                                            .char_limit(context::MAX_EXCERPT),
                                    )
                                    .changed()
                                {
                                    evidence.data["untrusted_text_excerpt"] = text.into();
                                }
                            }
                        });
                }
                let mut facts = evidence.data.clone();
                if let Some(fields) = facts.as_object_mut() {
                    fields.remove("untrusted_text_excerpt");
                }
                ui.collapsing("Local measurements", |ui| {
                    let json = serde_json::to_string_pretty(&facts).unwrap_or_default();
                    ScrollArea::vertical()
                        .id_salt("assistant-tool-measurements")
                        .max_height(123.0)
                        .show(ui, |ui| {
                            ui.add(
                                egui::Label::new(egui::RichText::new(json).monospace())
                                    .wrap()
                                    .selectable(true),
                            );
                        });
                });
                if evidence.data["state"] == "unavailable" {
                    ui.label("The local tool could not complete.");
                }
                ui.horizontal_wrapped(|ui| {
                    if ui.add(command(true, "Review result for ChatGPT")).clicked() {
                        event = Some(PanelEvent::Review);
                    }
                    if ui
                        .button("Keep local")
                        .on_hover_text("End the investigation without sharing this result")
                        .clicked()
                    {
                        event = Some(PanelEvent::Finish);
                    }
                });
            }
        }
        if approve {
            return self.approve_step(state).ok().map(PanelEvent::App);
        }
        if decline {
            let name = task.reply.call.tool.name();
            session.finished(Evidence::status(json!({"state":"not_approved"})));
            audit(&mut self.audit, name, "skipped");
        }
        event
    }
}

impl Session {
    fn finished(&mut self, evidence: Evidence) {
        let bindings = evidence
            .scan
            .as_ref()
            .and_then(Weak::upgrade)
            .map(|scan| self.references.add(&scan, &evidence.ids))
            .unwrap_or_default();
        self.include_names = false;
        self.include_paths = false;
        if let Some(task) = &mut self.task {
            if !bindings.is_empty() {
                self.cards.push(Card {
                    scan: evidence.scan.as_ref().expect("indexed card").clone(),
                    title: task.reply.call.tool.title(),
                    refs: bindings.clone(),
                });
            }
            task.work = Work::Done(evidence, bindings);
        }
    }
}

fn audit(records: &mut VecDeque<Audit>, tool: &'static str, outcome: &'static str) {
    if records.len() >= 48 {
        records.pop_front();
    }
    records.push_back(Audit {
        time: now(),
        tool,
        outcome,
    });
}

fn tool_result_size(data: &Value) -> Result<()> {
    ensure!(
        serde_json::to_vec(data)?.len() <= 28 << 10,
        "The tool result is too large to send. Leave out paths or reduce the preview."
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::{App, View};
    use std::{fs, sync::atomic::AtomicBool};

    #[test]
    fn tool_output_requires_explicit_result_review_and_current_scan() {
        let scratch = tempfile::Builder::new()
            .prefix("assistant-fixture-")
            .tempdir()
            .unwrap();
        let root = fs::canonicalize(scratch.path()).unwrap();
        let file = root.join("private-sample-notes.txt");
        fs::write(&file, "synthetic data").unwrap();
        let scan = Arc::new(
            open_gdu::gdu::scan(
                vec![root],
                Default::default(),
                &AtomicBool::new(false),
                |_| {},
            )
            .unwrap(),
        );
        let id = scan.index.find(&file).unwrap();
        let ui = egui::Context::default();
        let app = App::new(&ui, Vec::new(), View::Overview, None);
        let state = State::new(
            Some(&scan),
            None,
            false,
            (false, false),
            (&[], false),
            &app.settings,
        );
        let mut agent = Agent::default();
        let body = json!({"tools":tools::declarations(),"input":[{"role":"user","content":"Detailed summary"}]});
        agent.begin(&body, None);
        let reply = || Answer {
            inbox_call: None,
            text: String::new(),
            usage: None,
            tool: tools::completed_reply(&json!([{"type":"function_call","namespace":"storage",
                "name":"get_scan_summary","call_id":"call_1","arguments":"{}"}]))
            .unwrap(),
        };
        assert!(agent.receive(&mut reply()).unwrap());
        assert!(agent.prepare_next(&state).is_err());
        assert!(agent.audit.is_empty());
        assert!(matches!(
            agent.approve_step(&state).unwrap(),
            Interaction::Tool(_)
        ));
        assert!(
            agent
                .started(Ok(LocalWork::Ready(Evidence {
                    scan: Some(Arc::downgrade(&scan)),
                    ids: vec![id],
                    data: json!({"found":1}),
                    proposal: false,
                })))
                .is_none()
        );
        let next = agent.prepare_next(&state).unwrap();
        let encoded = next["input"][2]["output"].as_str().unwrap();
        assert!(encoded.contains("result:"));
        assert!(
            !encoded.contains("private-sample-notes") && !encoded.contains(file.to_str().unwrap())
        );
        assert_eq!(agent.audit.len(), 2);
        assert_eq!(agent.audit[0].outcome, "approved");
        let stale = State::new(
            Some(&scan),
            None,
            true,
            (false, false),
            (&[], false),
            &app.settings,
        );
        assert!(agent.prepare_next(&stale).is_err());
        agent.continued(next);
        assert!(agent.receive(&mut reply()).is_err());
    }
}
