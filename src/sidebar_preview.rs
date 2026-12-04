//! Opt-in development transport. The launcher owns stdin/stdout. Input is scoped to egui.
use eframe::egui::{
    self, Context, Event, FullOutput, Modifiers, PointerButton, RawInput, ViewportCommand,
    ViewportId, pos2, vec2,
};
use image::{
    ExtendedColorType, ImageEncoder,
    codecs::png::{CompressionType, FilterType, PngEncoder},
};
use serde::{Deserialize, Serialize};
use std::{
    io::{self, BufRead, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
enum Command {
    Watch { fresh: bool },
    Input { events: Vec<Input>, size: [f32; 2] },
    Size { width: u16, height: u16 },
    Rebuild { confirmed: bool },
    Close,
}

#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
enum Input {
    Move {
        x: f32,
        y: f32,
        mods: u8,
    },
    Button {
        x: f32,
        y: f32,
        button: u8,
        down: bool,
        mods: u8,
    },
    Wheel {
        x: f32,
        y: f32,
        dx: f32,
        dy: f32,
        mods: u8,
    },
    Key {
        key: String,
        down: bool,
        repeat: bool,
        mods: u8,
    },
    Text {
        text: String,
    },
    Paste {
        text: String,
    },
    Leave,
}

fn modifiers(bits: u8) -> Modifiers {
    Modifiers {
        shift: bits & 1 != 0,
        ctrl: bits & 2 != 0,
        alt: bits & 4 != 0,
        mac_cmd: bits & 8 != 0,
        command: bits & 8 != 0,
    }
}

impl Input {
    fn apply(self, raw: &mut RawInput) {
        let events = &mut raw.events;
        match self {
            Self::Move { x, y, mods } => {
                let held = modifiers(mods);
                events.push(Event::ModifiersChanged(held));
                events.push(Event::PointerMoved(pos2(x, y)));
            }
            Self::Button {
                x,
                y,
                button,
                down,
                mods,
            } => {
                let button = match button {
                    0 => PointerButton::Primary,
                    1 => PointerButton::Middle,
                    2 => PointerButton::Secondary,
                    _ => return,
                };
                let held = modifiers(mods);
                events.push(Event::ModifiersChanged(held));
                events.push(Event::PointerMoved(pos2(x, y)));
                events.push(Event::PointerButton {
                    pos: pos2(x, y),
                    button,
                    pressed: down,
                    modifiers: held,
                });
            }
            Self::Wheel { x, y, dx, dy, mods } => {
                let held = modifiers(mods);
                events.push(Event::ModifiersChanged(held));
                events.push(Event::PointerMoved(pos2(x, y)));
                events.push(Event::MouseWheel {
                    unit: egui::MouseWheelUnit::Point,
                    delta: vec2(-dx, -dy),
                    modifiers: held,
                    phase: egui::TouchPhase::Move,
                    source: egui::MouseWheelSource::Unknown,
                });
            }
            Self::Key {
                key,
                down,
                repeat,
                mods,
            } => {
                let held = modifiers(mods);
                events.push(Event::ModifiersChanged(held));
                if let Some(key) = egui::Key::from_name(&key) {
                    if down && held.command {
                        match key {
                            egui::Key::C => events.push(Event::Copy),
                            egui::Key::X => events.push(Event::Cut),
                            _ => {}
                        }
                    }
                    events.push(Event::Key {
                        key,
                        physical_key: None,
                        pressed: down,
                        repeat,
                        modifiers: held,
                    });
                }
            }
            Self::Text { text } if text.len() <= 8192 => events.push(Event::Text(text)),
            Self::Paste { text } if text.len() <= 8192 => events.push(Event::Paste(text)),
            Self::Leave => events.push(Event::PointerGone),
            _ => {}
        }
    }
}

#[derive(Serialize)]
struct Widget {
    id: String,
    role: String,
    name: String,
    rect: [f32; 4],
    disabled: bool,
}

fn widgets(ctx: &Context, output: &FullOutput) -> Vec<Widget> {
    let mut widgets = Vec::new();
    let Some(tree) = &output.platform_output.accesskit_update else {
        return widgets;
    };
    for (id, node) in &tree.nodes {
        if node.is_hidden() || id.0 == 0 {
            continue;
        }
        let name = node
            .label()
            .or_else(|| {
                matches!(node.role(), egui::Role::Label | egui::Role::ComboBox)
                    .then(|| node.value())
                    .flatten()
            })
            .or_else(|| node.placeholder());
        let Some(name) = name.filter(|text| !text.is_empty()) else {
            continue;
        };
        // egui created this nonzero ID from its own high-entropy widget hash.
        let widget_id = unsafe { egui::Id::from_high_entropy_bits(id.0) };
        let Some(response) = ctx.read_response(widget_id) else {
            continue;
        };
        let rect = ctx
            .layer_transform_to_global(response.layer_id)
            .unwrap_or_default()
            .mul_rect(response.interact_rect)
            .intersect(ctx.viewport_rect());
        if !rect.is_positive()
            || ctx
                .layer_id_at(rect.center())
                .is_some_and(|top| top != response.layer_id)
        {
            continue;
        }
        widgets.push(Widget {
            id: format!("{:016x}", id.0),
            role: format!("{:?}", node.role()),
            name: name.chars().take(256).collect(),
            rect: [rect.min.x, rect.min.y, rect.width(), rect.height()],
            disabled: node.is_disabled(),
        });
    }
    // Small labels and individual controls sit above larger labelled regions in the browser.
    widgets.sort_by(|a, b| {
        (b.rect[2] * b.rect[3])
            .total_cmp(&(a.rect[2] * a.rect[3]))
            .then_with(|| a.id.cmp(&b.id))
    });
    widgets
}

fn packet(meta: &[u8], png: &[u8]) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(&((4 + meta.len() + png.len()) as u32).to_be_bytes())?;
    out.write_all(&(meta.len() as u32).to_be_bytes())?;
    out.write_all(meta)?;
    out.write_all(png)?;
    out.flush()
}

type Frame = (Vec<u8>, Arc<egui::ColorImage>);

struct Preview {
    commands: Mutex<mpsc::Receiver<Command>>,
    deferred_input: Option<Command>,
    encoder: mpsc::SyncSender<Frame>,
    encoding: Arc<AtomicBool>,
    watching: Option<Instant>,
    last_frame: Option<Instant>,
    previous: Vec<egui::epaint::ClippedShape>,
    size: [f32; 2],
    dirty: bool,
    interacted: bool,
    close_requested: bool,
}

pub(super) fn attach(ctx: &Context) {
    ctx.enable_accesskit();
    let (send, commands) = mpsc::sync_channel(16);
    let wake = ctx.clone();
    thread::spawn(move || {
        for line in io::stdin().lock().lines().map_while(Result::ok) {
            let Ok(cmd) = serde_json::from_str::<Command>(&line) else {
                continue;
            };
            if send.send(cmd).is_err() {
                return;
            }
            wake.send_viewport_cmd(ViewportCommand::RequestPaintWhileHidden);
        }
        let _ = send.send(Command::Close);
        wake.request_repaint();
    });

    let (encoder, frames) = mpsc::sync_channel::<Frame>(1);
    let encoding = Arc::new(AtomicBool::new(false));
    let busy = encoding.clone();
    thread::spawn(move || {
        for (meta, pixels) in frames {
            let mut png = Vec::new();
            let encoded =
                PngEncoder::new_with_quality(&mut png, CompressionType::Fast, FilterType::Sub)
                    .write_image(
                        pixels.as_raw(),
                        pixels.width() as u32,
                        pixels.height() as u32,
                        ExtendedColorType::Rgba8,
                    );
            if encoded.is_ok() && packet(&meta, &png).is_err() {
                break;
            }
            busy.store(false, Ordering::Release);
        }
    });
    ctx.add_plugin(Preview {
        commands: Mutex::new(commands),
        deferred_input: None,
        encoder,
        encoding,
        watching: None,
        last_frame: None,
        previous: Vec::new(),
        size: [0.0; 2],
        dirty: true,
        interacted: false,
        close_requested: false,
    });
}

pub(super) fn finish_close(app: &mut crate::app::App, ctx: &Context) {
    if let Some(plugin) = ctx.plugin_opt::<Preview>()
        && plugin.lock().close_requested
        && app.finder_approval_job.is_none()
    {
        app.menu_bar.quitting = true;
        ctx.send_viewport_cmd(ViewportCommand::Close);
    }
}

impl egui::Plugin for Preview {
    fn debug_name(&self) -> &'static str {
        "Open-GDU sidebar preview"
    }

    fn input_hook(&mut self, ctx: &Context, raw: &mut RawInput) {
        self.interacted |= raw.events.iter().any(|e| {
            matches!(
                e,
                Event::PointerButton { pressed: true, .. }
                    | Event::Key { pressed: true, .. }
                    | Event::Text(_)
            )
        });
        let commands = self.commands.get_mut().expect("preview input").try_iter();
        for cmd in self.deferred_input.take().into_iter().chain(commands) {
            match cmd {
                Command::Watch { fresh } => {
                    self.watching = Some(Instant::now());
                    self.dirty |= fresh;
                }
                Command::Input { mut events, size } if size == self.size && events.len() <= 128 => {
                    // A click can give a text field focus or open the next screen.
                    // Let egui apply it before delivering subsequent browser input.
                    let release = events
                        .iter()
                        .position(|event| matches!(event, Input::Button { down: false, .. }));
                    if let Some(end) = release
                        && end + 1 < events.len()
                    {
                        self.deferred_input = Some(Command::Input {
                            events: events.split_off(end + 1),
                            size,
                        });
                    }
                    for event in events {
                        self.interacted |= !matches!(event, Input::Move { .. } | Input::Leave);
                        event.apply(raw);
                    }
                    if release.is_some() {
                        ctx.request_repaint();
                        break;
                    }
                }
                Command::Size { width, height } => {
                    ctx.send_viewport_cmd(ViewportCommand::InnerSize(vec2(
                        f32::from(width.clamp(390, 2400)),
                        f32::from(height.clamp(460, 1500)),
                    )));
                }
                Command::Rebuild { confirmed } => {
                    if self.interacted && !confirmed {
                        let _ = packet(br#"{"state":"pending"}"#, &[]);
                    } else {
                        let _ = packet(br#"{"state":"restarting"}"#, &[]);
                        self.close_requested = true;
                    }
                }
                Command::Close => self.close_requested = true,
                _ => {}
            }
        }
    }

    fn output_hook(&mut self, ctx: &Context, out: &mut FullOutput) {
        if ctx.viewport_id() != ViewportId::ROOT
            || self
                .watching
                .is_none_or(|t| t.elapsed() > Duration::from_secs(7))
        {
            return;
        }
        let size = ctx.viewport_rect().size().into();
        // A requested native reference and its mirror must use the same paint pass,
        // including transient tooltips, scrollbars and animation.
        let reference = out.viewport_output.get(&ViewportId::ROOT).is_some_and(|v| {
            v.commands
                .iter()
                .any(|cmd| matches!(cmd, ViewportCommand::Screenshot(_)))
        });
        self.dirty |= !out.textures_delta.is_empty() || self.size != size;
        if !reference && !self.dirty && self.previous == out.shapes {
            return;
        }
        const INTERVAL: Duration = Duration::from_millis(100);
        if !reference
            && (self.last_frame.is_some_and(|t| t.elapsed() < INTERVAL)
                || self.encoding.load(Ordering::Acquire))
        {
            ctx.request_repaint_after(INTERVAL);
            return;
        }
        let meta = serde_json::to_vec(&serde_json::json!({
            "size": size, "widgets": widgets(ctx, out), "native_reference": reference
        }))
        .expect("frame metadata");
        let Some(root) = out.viewport_output.get_mut(&ViewportId::ROOT) else {
            return;
        };
        self.previous.clone_from(&out.shapes);
        self.size = size;
        self.last_frame = Some(Instant::now());
        self.dirty = false;
        self.encoding.store(true, Ordering::Release);
        let encoder = self.encoder.clone();
        let busy = self.encoding.clone();
        root.commands
            .push(ViewportCommand::Screenshot(egui::ScreenshotCallback::new(
                move |image| {
                    if encoder.try_send((meta, image)).is_err() {
                        busy.store(false, Ordering::Release);
                    }
                },
            )));
    }
}
