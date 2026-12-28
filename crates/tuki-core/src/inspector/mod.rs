//! Standalone runtime debugging. Socket work never touches the VM. Protocol requests
//! are executed on its owner thread, including inside the engine's pause callback.

mod backend;
mod heap_snapshot;
mod memory;
mod rdp;
mod rdp_values;
pub mod storage;
mod transport;

use std::{
    cell::{Cell, RefCell},
    collections::HashMap,
    net::SocketAddr,
    rc::Rc,
    sync::atomic::Ordering,
};

use libjs_sys::libjs_rust::api::{DebuggerPauseInfo, PauseReason, ResumeMode, SourceCode};
use serde_json::json;

use crate::{error::TukiError, values::Ctx};
use backend::Source;
use transport::Event;

/// The protocol selected for an inspector listener.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Protocol {
    #[default]
    Rdp,
}

/// Host-controlled listener configuration. Port zero selects a free port.
#[derive(Clone, Debug)]
pub struct InspectorOptions {
    pub host: String,
    pub port: u16,
    pub break_on_start: bool,
    pub protocol: Protocol,
    pub title: String,
}

impl Default for InspectorOptions {
    fn default() -> Self {
        Self {
            host: "127.0.0.1".into(),
            port: 9229,
            break_on_start: false,
            protocol: Protocol::Rdp,
            title: "Tuki".into(),
        }
    }
}

pub(crate) struct Inspector {
    transport: transport::Transport,
    options: InspectorOptions,
    sessions: RefCell<HashMap<u64, rdp::Session>>,
    sources: RefCell<Vec<Source>>,
    sources_dirty: Cell<bool>,
    source_limit: Cell<bool>,
    source_bytes: Cell<usize>,
    owner: Cell<Option<u64>>,
    initial_break: Cell<bool>,
    console: RefCell<Vec<(u64, serde_json::Value)>>,
    console_dirty: Cell<bool>,
    console_sequence: Cell<u64>,
    evaluations_dirty: Cell<bool>,
    storage_dirty: Cell<bool>,
}

impl Inspector {
    pub(crate) fn start(ctx: Ctx<'_>, options: InspectorOptions) -> Result<Rc<Self>, TukiError> {
        crate::permissions::check_category(
            ctx,
            crate::permissions::PermissionKind::Inspector,
            "inspector.listen",
        )
        .map_err(|error| TukiError::Engine(error.to_string()))?;
        let transport = transport::Transport::bind(&options.host, options.port)
            .map_err(|error| TukiError::Engine(format!("Cannot start RDP inspector: {error}")))?;
        let inspector = Rc::new(Self {
            transport,
            initial_break: Cell::new(options.break_on_start),
            options,
            sessions: RefCell::new(HashMap::new()),
            sources: RefCell::new(Vec::new()),
            sources_dirty: Cell::new(false),
            source_limit: Cell::new(false),
            source_bytes: Cell::new(0),
            owner: Cell::new(None),
            console: RefCell::new(Vec::new()),
            console_dirty: Cell::new(false),
            console_sequence: Cell::new(0),
            evaluations_dirty: Cell::new(false),
            storage_dirty: Cell::new(false),
        });
        ctx.vm().enable_debugging();
        let debugger = ctx
            .vm()
            .debugger()
            .ok_or_else(|| TukiError::Engine("Debugger did not enable".into()))?;
        let weak = Rc::downgrade(&inspector);
        debugger.set_host_poll_callback(move |vm| {
            if let Some(inspector) = weak.upgrade()
                && (inspector.transport.inbox.pending.load(Ordering::Acquire)
                    || inspector.sources_dirty.get()
                    || inspector.console_dirty.get()
                    || inspector.evaluations_dirty.get()
                    || inspector.storage_dirty.get())
                && let Ok(ctx) = Ctx::new(vm)
            {
                inspector.poll(ctx, None, false);
            }
        });
        let weak = Rc::downgrade(&inspector);
        debugger.set_source_callback(move |vm, source| {
            if let Some(inspector) = weak.upgrade() {
                inspector.record_source(Ctx::new(vm).ok(), source);
            }
        });
        let weak = Rc::downgrade(&inspector);
        debugger.set_pause_callback(move |vm, pause| {
            if let Some(inspector) = weak.upgrade()
                && let Ok(ctx) = Ctx::new(vm)
            {
                inspector.paused(ctx, pause);
            } else if let Some(debugger) = vm.debugger() {
                debugger.continue_execution(ResumeMode::Continue);
            }
        });
        if options_break(&inspector) {
            debugger.request_pause_on_next_bytecode_execution();
        }
        Ok(inspector)
    }

    pub(crate) fn address(&self) -> SocketAddr {
        self.transport.address
    }

    pub(crate) async fn notified(&self) {
        self.transport.inbox.notify.notified().await;
    }

    pub fn record_source(&self, ctx: Option<Ctx<'_>>, code: Rc<SourceCode>) {
        let Some(ctx) = ctx else { return };
        if !user_source(&code) {
            return;
        }
        let mut sources = self.sources.borrow_mut();
        if sources.iter().any(|source| Rc::ptr_eq(&source.code, &code)) {
            return;
        }
        // Bound the debugger's source cache independently of the application's module cache.
        if sources.len() >= 1024
            || self
                .source_bytes
                .get()
                .saturating_add(code.length_in_code_units() * 2)
                > 32 * 1024 * 1024
        {
            self.source_limit.set(true);
            self.sources_dirty.set(true);
            return;
        }
        self.source_bytes
            .set(self.source_bytes.get() + code.length_in_code_units() * 2);
        let mut source = Source::new(ctx, code);
        if !source.url.contains(':') || source.url == "debugger eval code" {
            source.url = format!("tuki-debugger://source/{}", sources.len());
        }
        sources.push(source);
        self.sources_dirty.set(true);
    }

    pub(crate) fn poll(&self, ctx: Ctx<'_>, pause: Option<&DebuggerPauseInfo<'_>>, wait: bool) {
        if let Some(event) = self.transport.inbox.pop(wait) {
            self.handle(ctx, pause, event);
        }
        if pause.is_some()
            && !ctx
                .vm()
                .debugger()
                .is_some_and(|debugger| debugger.is_paused())
        {
            return;
        }
        while let Some(event) = self.transport.inbox.pop(false) {
            self.handle(ctx, pause, event);
            if pause.is_some()
                && !ctx
                    .vm()
                    .debugger()
                    .is_some_and(|debugger| debugger.is_paused())
            {
                return;
            }
        }
        let mut sessions = self.sessions.borrow_mut();
        if self.source_limit.get() {
            for session in sessions.values() {
                session.peer.send(json!({
                    "from": "thread",
                    "error": "resourceLimit",
                    "message": "Inspector source cache exceeded 1024 sources or 32 MiB; restart the inspector",
                }));
                session.peer.close();
            }
        }
        let sources_dirty = self.sources_dirty.replace(false);
        let console_dirty = self.console_dirty.replace(false);
        if sources_dirty || console_dirty {
            for session in sessions.values_mut() {
                session.flush_resources(self, ctx);
            }
        }
        if self.evaluations_dirty.replace(false) {
            for session in sessions.values_mut() {
                session.flush_evaluations(ctx);
            }
        }
        if self.storage_dirty.replace(false) {
            for session in sessions.values_mut() {
                session.flush_storage(self, ctx);
            }
        }
        let closed: Vec<_> = sessions
            .iter()
            .filter(|(_, session)| session.peer.closed.load(Ordering::Acquire))
            .map(|(id, _)| *id)
            .collect();
        for id in closed {
            self.disconnect(ctx, &mut sessions, id);
        }
    }

    fn disconnect(&self, ctx: Ctx<'_>, sessions: &mut HashMap<u64, rdp::Session>, id: u64) {
        if let Some(mut session) = sessions.remove(&id) {
            session.detach(ctx);
        }
        if self.owner.get() == Some(id) {
            self.owner.set(None);
            self.initial_break.set(false);
            let debugger = ctx.vm().debugger().unwrap();
            debugger.set_pause_on_exceptions(libjs_sys::libjs_rust::api::PauseOnExceptions::None);
            // Resume before processing a replacement connection's queued attach request.
            if debugger.is_paused() {
                debugger.continue_execution(ResumeMode::Continue);
            }
        }
    }

    fn handle(&self, ctx: Ctx<'_>, pause: Option<&DebuggerPauseInfo<'_>>, event: Event) {
        let mut sessions = self.sessions.borrow_mut();
        match event {
            Event::Closed(id) => {
                self.disconnect(ctx, &mut sessions, id);
            }
            Event::Packet(peer, packet) => {
                if !peer.closed.load(Ordering::Acquire) {
                    sessions
                        .entry(peer.id)
                        .or_insert_with(|| rdp::Session::new(peer))
                        .dispatch(self, ctx, pause, packet);
                }
            }
        }
    }

    fn paused(&self, ctx: Ctx<'_>, pause: &DebuggerPauseInfo<'_>) {
        if let Some(range) = &pause.source_range {
            self.record_source(Some(ctx), range.code.clone());
        }
        self.poll(ctx, Some(pause), false);
        if !ctx.vm().debugger().unwrap().is_paused() {
            self.initial_break.set(false);
            return;
        }
        if pause
            .source_range
            .as_ref()
            .is_some_and(|range| !user_source(&range.code))
        {
            let debugger = ctx.vm().debugger().unwrap();
            debugger.continue_execution_preserving_step_state();
            // An interrupt can first enter a private timer or promise dispatcher.
            // LibJS consumes its entry-pause request before this callback, so keep
            // it pending until executable user code is reached.
            if self.initial_break.get()
                || (self.owner.get().is_some() && pause.reason == PauseReason::Entry)
            {
                debugger.request_pause_on_next_bytecode_execution();
            }
            return;
        }
        let initial = self.initial_break.replace(false);
        if !initial && self.owner.get().is_none() {
            ctx.vm()
                .debugger()
                .unwrap()
                .continue_execution(ResumeMode::Continue);
            return;
        }
        if !initial {
            let should_pause = self
                .sessions
                .borrow_mut()
                .get_mut(&self.owner.get().unwrap())
                .is_some_and(|session| session.accept_pause(self, ctx, pause));
            if !should_pause {
                ctx.vm()
                    .debugger()
                    .unwrap()
                    .continue_execution_preserving_step_state();
                return;
            }
        }
        let mut announced = false;
        loop {
            if let Some(owner) = self.owner.get() {
                if !announced {
                    if let Some(session) = self.sessions.borrow_mut().get_mut(&owner) {
                        session.pause(
                            self,
                            ctx,
                            pause,
                            if initial { Some("interrupted") } else { None },
                        );
                    }
                    announced = true;
                }
            } else if announced || !initial {
                ctx.vm()
                    .debugger()
                    .unwrap()
                    .continue_execution(ResumeMode::Continue);
                break;
            }
            if ctx.vm().interrupt_requested() {
                ctx.vm()
                    .debugger()
                    .unwrap()
                    .continue_execution(ResumeMode::Continue);
                break;
            }
            self.poll(ctx, Some(pause), true);
            if !ctx.vm().debugger().unwrap().is_paused() {
                break;
            }
        }
        for session in self.sessions.borrow_mut().values_mut() {
            session.resumed();
        }
    }

    pub(crate) fn output(&self, text: &str, error: bool) {
        let mut console = self.console.borrow_mut();
        if console.len() == 1000 {
            console.remove(0);
        }
        let sequence = self.console_sequence.get() + 1;
        self.console_sequence.set(sequence);
        console.push((
            sequence,
            json!({
                "level": if error { "error" } else { "log" },
                "arguments": [text],
                "timeStamp": rdp::timestamp(),
                "filename": "",
                "lineNumber": 0,
                "columnNumber": 0,
            }),
        ));
        self.console_dirty.set(true);
    }
}

pub(super) fn user_source(code: &SourceCode) -> bool {
    let filename = libjs_sys::libjs_rust::api::Utf16View::of_string(code.filename()).to_utf8();
    filename == "tuki:main" || !(filename.starts_with("tuki:") || filename.starts_with("node:"))
}

fn options_break(inspector: &Inspector) -> bool {
    inspector.options.break_on_start
}

pub(crate) fn current(ctx: Ctx<'_>) -> Option<Rc<Inspector>> {
    crate::runtime::host::HostState::get(ctx.vm())
        .ok()?
        .inspector
        .borrow()
        .as_ref()?
        .upgrade()
}

pub(crate) fn register_source(ctx: Ctx<'_>, code: &Rc<SourceCode>) {
    if let Some(inspector) = current(ctx) {
        inspector.record_source(Some(ctx), code.clone());
    }
}

/// Forward formatted console output to attached debugger clients.
pub fn console_output(ctx: Ctx<'_>, text: &str, error: bool) {
    if let Some(inspector) = current(ctx) {
        inspector.output(text, error);
    }
}

/// Forward a native output chunk without decoding it when no inspector is active.
pub fn console_bytes(ctx: Ctx<'_>, bytes: &[u8], error: bool) {
    if let Some(inspector) = current(ctx) {
        inspector.output(&String::from_utf8_lossy(bytes), error);
    }
}

/// Schedule storage refresh when a native database operation may change it.
pub fn storage_changed(ctx: Ctx<'_>) {
    if let Some(inspector) = current(ctx) {
        inspector.storage_dirty.set(true);
    }
}
