//! RDP actor forms follow Ladybird's LibDevTools actors. Browser-only actors are
//! deliberately absent. Actor names and remote handles belong to one connection.

#[path = "rdp_storage.rs"]
mod storage;

use super::rdp_values;
use super::{
    Inspector,
    backend::{self, Handles},
    transport::Peer,
};
use crate::values::{Ctx, Function, Persistent, Promise, Value};
use base64::Engine as _;
use libjs_sys::libjs_rust::api::{
    self, DebuggerPauseInfo, PauseOnExceptions, PauseReason, ResumeMode, Utf16View,
};
use serde_json::{Value as Json, json};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

pub(super) fn timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

type Response = Result<Option<Json>, (&'static str, String)>;

struct PendingEvaluation {
    id: String,
    input: String,
    promise: Persistent,
    wrapped: bool,
}

#[derive(Clone, Copy)]
struct Request<'a> {
    actor: &'a str,
    method: &'a str,
    packet: &'a Json,
}

impl Request<'_> {
    fn unsupported(&self) -> (&'static str, String) {
        (
            "unrecognizedPacketType",
            format!("Actor {} does not support {}", self.actor, self.method),
        )
    }
}

pub(super) struct Session {
    pub peer: Arc<Peer>,
    handles: Handles,
    resources: HashSet<String>,
    sent_sources: usize,
    sent_console: u64,
    epoch: u64,
    frames: Vec<Json>,
    environments: HashMap<String, Json>,
    breakpoints: backend::Breakpoints,
    skip_breakpoints: bool,
    debugger_statements: bool,
    pause_on_exceptions: bool,
    ignore_caught: bool,
    memory_attached: bool,
    target_watched: bool,
    heap_graph: Option<super::memory::HeapGraph>,
    heap_snapshot: Option<(String, Arc<[u8]>)>,
    next_snapshot: u64,
    legacy_console: bool,
    legacy_thread: bool,
    next_iterator: u64,
    next_evaluation: u64,
    iterators: HashMap<String, (Json, bool)>,
    blackboxed: HashSet<String>,
    pause_points: HashMap<String, HashMap<(u32, u32), u8>>,
    condition_error: Option<Json>,
    paused_state: Option<Json>,
    pause_resource_sent: bool,
    evaluations: Vec<PendingEvaluation>,
    storage: storage::Stores,
}

impl Session {
    pub fn new(peer: Arc<Peer>) -> Self {
        Self {
            peer,
            handles: Handles::default(),
            resources: HashSet::new(),
            sent_sources: 0,
            sent_console: 0,
            epoch: 0,
            frames: Vec::new(),
            environments: HashMap::new(),
            breakpoints: backend::Breakpoints::default(),
            skip_breakpoints: false,
            debugger_statements: true,
            pause_on_exceptions: false,
            ignore_caught: true,
            memory_attached: false,
            heap_graph: None,
            heap_snapshot: None,
            next_snapshot: 1,
            target_watched: false,
            legacy_console: false,
            legacy_thread: false,
            next_iterator: 1,
            next_evaluation: 1,
            iterators: HashMap::new(),
            blackboxed: HashSet::new(),
            pause_points: HashMap::new(),
            condition_error: None,
            paused_state: None,
            pause_resource_sent: false,
            evaluations: Vec::new(),
            storage: storage::Stores::default(),
        }
    }

    fn send(&self, actor: &str, mut packet: Json) {
        packet["from"] = json!(actor);
        self.peer.send(packet);
    }

    fn error(&self, actor: &str, code: &str, message: &str) {
        self.send(actor, json!({"error":code,"message":message}));
    }

    fn tab(&self, inspector: &Inspector) -> Json {
        json!({
            "actor": "tab",
            "title": inspector.options.title,
            "url": "tuki-debugger://runtime/1",
            "browserId": 1,
            "browsingContextID": 1,
            "outerWindowID": 1,
            "traits": {
                "watcher": true,
                "supportsReloadDescriptor": false,
                "supportsNavigation": false,
            },
        })
    }

    fn target(&self, inspector: &Inspector) -> Json {
        json!({
            "actor": "target",
            "targetType": "frame",
            "title": inspector.options.title,
            "url": "tuki-debugger://runtime/1",
            "browsingContextID": 1,
            "outerWindowID": 1,
            "innerWindowId": 1,
            "topInnerWindowId": 1,
            "processID": std::process::id(),
            "isTopLevelTarget": true,
            "isPrivate": false,
            "isPopup": false,
            "followWindowGlobalLifeCycle": true,
            "consoleActor": "console",
            "threadActor": "thread",
            "memoryActor": "memory",
            "traits": {
                "frames": false,
                "isBrowsingContext": true,
                "navigation": false,
                "supportsTopLevelTargetFlag": true,
                "watchpoints": false,
                "heapSnapshots": true,
            },
        })
    }

    fn source(&self, inspector: &Inspector, ctx: Ctx<'_>, index: usize) -> Json {
        let sources = inspector.sources.borrow();
        let source = &sources[index];
        // Reading linked source maps must recheck the live read policy, even after caching.
        let map = backend::source_map(ctx, &source.identity)
            .ok()
            .flatten()
            .map(|map| {
                format!(
                    "data:application/json;base64,{}",
                    base64::engine::general_purpose::STANDARD.encode(map)
                )
            });
        json!({
            "actor": format!("source{index}"),
            "url": source.url,
            "isBlackBoxed": self.blackboxed.contains(&source.url),
            "sourceMapBaseURL": source.identity,
            "sourceMapURL": map,
            "introductionType": "scriptElement",
            "isInlineSource": false,
            "sourceStartLine": 1,
            "sourceStartColumn": 0,
            "sourceLength": source.code.length_in_code_units(),
            "resourceId": format!("source-{index}"),
            "browsingContextID": 1,
            "innerWindowId": 1,
            "extensionName": null,
        })
    }

    fn resource(&self, kind: &str, values: Vec<Json>) {
        if values.is_empty() || !self.target_watched {
            return;
        }
        self.send(
            "target",
            json!({"type":"resources-available-array","array":[[kind,values]]}),
        );
    }

    pub fn flush_resources(&mut self, inspector: &Inspector, ctx: Ctx<'_>) {
        if let Err(error) = self.breakpoints.refresh(ctx, &inspector.sources.borrow()) {
            self.error("breakpoints", "badParameterType", &error);
            self.peer.close();
        }
        if self.target_watched && self.resources.contains("source") {
            let count = inspector.sources.borrow().len();
            let sources = (self.sent_sources..count)
                .map(|index| self.source(inspector, ctx, index))
                .collect();
            self.resource("source", sources);
            self.sent_sources = count;
        }
        self.flush_storage(inspector, ctx);
        if self.target_watched && self.resources.contains("console-message") || self.legacy_console
        {
            let console = inspector.console.borrow();
            for (_, message) in console
                .iter()
                .filter(|(sequence, _)| *sequence > self.sent_console)
            {
                if self.legacy_console {
                    self.send(
                        "console",
                        json!({"type":"consoleAPICall","message":message}),
                    );
                }
                if self.resources.contains("console-message") {
                    let mut message = message.clone();
                    message["resourceType"] = json!("console-message");
                    self.resource("console-message", vec![message]);
                }
            }
            self.sent_console = console
                .last()
                .map_or(self.sent_console, |(sequence, _)| *sequence);
        }
        if self.target_watched
            && self.resources.contains("thread-state")
            && !self.pause_resource_sent
            && let Some(state) = &self.paused_state
        {
            self.resource("thread-state", vec![state.clone()]);
            self.pause_resource_sent = true;
        }
    }

    fn claim(&mut self, inspector: &Inspector) -> Result<(), String> {
        if inspector
            .owner
            .get()
            .is_some_and(|owner| owner != self.peer.id)
        {
            return Err("Another connection owns execution control".into());
        }
        inspector.owner.set(Some(self.peer.id));
        Ok(())
    }

    pub fn detach(&mut self, ctx: Ctx<'_>) {
        self.breakpoints.detach(ctx);
    }

    fn detach_owner(&mut self, inspector: &Inspector, ctx: Ctx<'_>) {
        self.detach(ctx);
        self.resumed();
        if inspector.owner.get() == Some(self.peer.id) {
            inspector.owner.set(None);
            inspector.initial_break.set(false);
            if let Some(debugger) = ctx.vm().debugger() {
                if debugger.is_paused() {
                    debugger.continue_execution(ResumeMode::Continue);
                }
                debugger.set_pause_on_exceptions(PauseOnExceptions::None);
            }
        }
    }

    pub fn dispatch(
        &mut self,
        inspector: &Inspector,
        ctx: Ctx<'_>,
        pause: Option<&DebuggerPauseInfo<'_>>,
        packet: Json,
    ) {
        let Some(actor) = packet.get("to").and_then(Json::as_str) else {
            self.error(
                "root",
                "badParameterType",
                "Packet requires a string 'to' actor",
            );
            return;
        };
        let Some(method) = packet.get("type").and_then(Json::as_str) else {
            self.error(actor, "badParameterType", "Packet requires a string 'type'");
            return;
        };
        if let Err(error) = crate::permissions::check_category(
            ctx,
            crate::permissions::PermissionKind::Inspector,
            "inspector.command",
        ) {
            self.error(actor, "accessDenied", &error.to_string());
            self.peer.close();
            return;
        }
        match self.request(inspector, ctx, pause, actor, method, &packet) {
            Ok(Some(response)) => self.send(actor, response),
            Ok(None) => {}
            Err((code, message)) => self.error(actor, code, &message),
        }
    }

    fn request(
        &mut self,
        inspector: &Inspector,
        ctx: Ctx<'_>,
        pause: Option<&DebuggerPauseInfo<'_>>,
        actor: &str,
        method: &str,
        packet: &Json,
    ) -> Response {
        let request = Request {
            actor,
            method,
            packet,
        };
        match actor {
            "root" => self.root_request(inspector, request),
            "device" => self.device_request(request),
            "preference" => Err((
                "unsupported",
                "Firefox preferences cannot be changed in Tuki".into(),
            )),
            "tab" => self.tab_request(inspector, request),
            "watcher" => self.watcher_request(inspector, ctx, request),
            "targetConfiguration" => self.target_configuration_request(request),
            "threadConfiguration" => self.thread_configuration_request(inspector, ctx, request),
            "target" => self.target_request(inspector, ctx, request),
            "thread" => self.thread_request(inspector, ctx, pause, request),
            "blackboxing" => self.blackboxing_request(request),
            "breakpoints" => self.breakpoints_request(inspector, ctx, request),
            "console" => self.console_request(inspector, ctx, pause, request),
            "memory" => self.memory_request(ctx, request),
            "heapSnapshotFile" => self.heap_snapshot_request(request),
            "localStorage" | "sessionStorage" if self.storage.contains(actor) => {
                self.storage_request(ctx, request)
            }
            _ if actor.starts_with("source") => self.source_request(inspector, pause, request),
            _ if self.frame_index(actor).is_some() => self.frame_request(ctx, pause, request),
            _ if self.environments.contains_key(actor) => self.environment_request(request),
            _ if self.iterators.contains_key(actor) => self.iterator_request(request),
            _ if self.handles.contains(actor) => self.object_request(ctx, request),
            _ => Err(("noSuchActor", format!("Unknown or expired actor {actor}"))),
        }
    }

    fn root_request(&mut self, inspector: &Inspector, request: Request<'_>) -> Response {
        let packet = request.packet;
        let unsupported = || request.unsupported();
        let mut response = json!({});
        match request.method {
            "connect" => {}
            "getRoot" => {
                response = json!({"selected":0,"deviceActor":"device","preferenceActor":"preference","heapSnapshotFileActor":"heapSnapshotFile"})
            }
            "listTabs" => response = json!({"tabs":[self.tab(inspector)]}),
            "getTab" if packet["browserId"] == 1 => response = json!({"tab":self.tab(inspector)}),
            "listAddons" => response = json!({"addons":[]}),
            "listWorkers" => response = json!({"workers":[]}),
            "listProcesses" => response = json!({"processes":[]}),
            "listServiceWorkerRegistrations" => response = json!({"registrations":[]}),
            _ => return Err(unsupported()),
        }
        Ok(Some(response))
    }

    fn device_request(&mut self, request: Request<'_>) -> Response {
        let unsupported = || request.unsupported();
        let mut response = json!({});
        match request.method {
            "getDescription" => {
                response = json!({"value": {
                    "apptype": "tuki",
                    "name": "Tuki",
                    "brandName": "Tuki",
                    "version": crate::version::version(),
                    "os": std::env::consts::OS,
                    "channel": "release",
                    "deviceName": "Tuki",
                    "canDebugServiceWorkers": false,
                }})
            }
            _ => return Err(unsupported()),
        }
        Ok(Some(response))
    }

    fn tab_request(&mut self, inspector: &Inspector, request: Request<'_>) -> Response {
        let unsupported = || request.unsupported();
        let mut response = json!({});
        match request.method {
            "getFavicon" => response = json!({"favicon":null}),
            "getTarget" => response = json!({"frame":self.target(inspector)}),
            "getWatcher" => {
                response = json!({
                    "actor": "watcher",
                    "traits": {
                        "frame": true,
                        "process": false,
                        "worker": false,
                        "service_worker": false,
                        "shared_worker": false,
                        "resources": {
                            "source": true,
                            "thread-state": true,
                            "console-message": true,
                            "local-storage": true,
                            "session-storage": true,
                            "error-message": false,
                            "document-event": false,
                        },
                    },
                })
            }
            _ => return Err(unsupported()),
        }
        Ok(Some(response))
    }

    fn watcher_request(
        &mut self,
        inspector: &Inspector,
        ctx: Ctx<'_>,
        request: Request<'_>,
    ) -> Response {
        let actor = request.actor;
        let method = request.method;
        let packet = request.packet;
        let bad = |message: &str| ("badParameterType", message.to_owned());
        let wrong = |message: &str| ("wrongState", message.to_owned());
        let unsupported = || request.unsupported();
        let mut response = json!({});
        match request.method {
            "getBlackboxingActor" => response = json!({"blackboxing":"blackboxing"}),
            "getBreakpointListActor" => response = json!({"breakpointList":"breakpoints"}),
            "getThreadConfigurationActor" => {
                response = json!({"configuration":{"actor":"threadConfiguration"}})
            }
            "getTargetConfigurationActor" => {
                response = json!({"configuration": {
                    "actor": "targetConfiguration",
                    "configuration": {},
                    "traits": {"supportedOptions": {}},
                }})
            }
            "watchTargets" => {
                if packet["targetType"] != "frame" {
                    return Err((
                        "unsupported",
                        "Only the runtime frame target is available".into(),
                    ));
                }
                if self.resources.contains("thread-state") {
                    self.claim(inspector).map_err(|error| wrong(&error))?;
                }
                self.target_watched = true;
                self.send(actor, response);
                self.send(
                    actor,
                    json!({"type":"target-available-form","target":self.target(inspector)}),
                );
                self.flush_resources(inspector, ctx);
                return Ok(None);
            }
            "unwatchTargets" => {
                self.detach_owner(inspector, ctx);
                self.target_watched = false;
                self.handles.clear();
                self.iterators.clear();
                self.environments.clear();
                self.heap_graph = None;
                self.heap_snapshot = None;
                self.evaluations.clear();
                self.storage = storage::Stores::default();
                self.sent_sources = 0;
                self.sent_console = 0;
                self.pause_resource_sent = false;
            }
            "watchResources" | "unwatchResources" => {
                let kinds = packet["resourceTypes"]
                    .as_array()
                    .ok_or_else(|| bad("resourceTypes must be an array"))?;
                for kind in kinds {
                    let kind = kind
                        .as_str()
                        .ok_or_else(|| bad("Resource type must be a string"))?;
                    if ![
                        "source",
                        "thread-state",
                        "console-message",
                        "local-storage",
                        "session-storage",
                    ]
                    .contains(&kind)
                    {
                        return Err(("unsupported", format!("Resource {kind} is unavailable")));
                    }
                }
                if method == "watchResources" {
                    for kind in kinds {
                        self.check_storage(ctx, kind.as_str().unwrap_or_default())
                            .map_err(|error| ("storageError", error))?;
                    }
                }
                for kind in kinds {
                    let kind = kind
                        .as_str()
                        .ok_or_else(|| bad("Resource type must be a string"))?;
                    if method == "watchResources" {
                        if kind == "thread-state" && self.target_watched {
                            self.claim(inspector).map_err(|e| wrong(&e))?;
                        }
                        self.resources.insert(kind.into());
                    } else {
                        self.resources.remove(kind);
                        if kind == "thread-state" && !self.legacy_thread {
                            self.detach_owner(inspector, ctx);
                        }
                        if kind == "thread-state" {
                            self.pause_resource_sent = false;
                        }
                        if kind == "source" {
                            self.sent_sources = 0;
                        }
                        if kind == "console-message" {
                            self.sent_console = 0;
                        }
                        self.storage.unwatch(kind);
                    }
                }
                self.send(actor, response);
                self.flush_resources(inspector, ctx);
                return Ok(None);
            }
            _ => return Err(unsupported()),
        }
        Ok(Some(response))
    }

    fn target_configuration_request(&mut self, request: Request<'_>) -> Response {
        let packet = request.packet;
        let mut response = json!({});
        match request.method {
            "isJavascriptEnabled" => response = json!({"javascriptEnabled":true}),
            "updateConfiguration" => {
                if !packet["configuration"].is_object() {
                    return Err(("badParameterType", "configuration must be an object".into()));
                }
                // Firefox sends browser preferences at startup even when supportedOptions is
                // empty. Its actor filters unsupported keys and returns only applied settings.
                response = json!({"configuration":{}});
            }
            _ => return Err(request.unsupported()),
        }
        Ok(Some(response))
    }

    fn thread_configuration_request(
        &mut self,
        inspector: &Inspector,
        ctx: Ctx<'_>,
        request: Request<'_>,
    ) -> Response {
        let packet = request.packet;
        let bad = |message: &str| ("badParameterType", message.to_owned());
        let wrong = |message: &str| ("wrongState", message.to_owned());
        let unsupported = || request.unsupported();
        let response = json!({});
        match request.method {
            "updateConfiguration" => {
                let configuration = packet["configuration"]
                    .as_object()
                    .ok_or_else(|| bad("configuration must be an object"))?;
                for (key, value) in configuration {
                    if ![
                        "pauseOnExceptions",
                        "ignoreCaughtExceptions",
                        "skipBreakpoints",
                        "shouldPauseOnDebuggerStatement",
                    ]
                    .contains(&key.as_str())
                    {
                        // Firefox also sends stack-history and browser UI preferences. Follow
                        // its configuration actor by filtering options this runtime cannot apply.
                        continue;
                    }
                    if !value.is_boolean() && !value.is_null() {
                        return Err(bad("Thread options must be boolean or null"));
                    }
                }
                self.claim(inspector).map_err(|e| wrong(&e))?;
                self.skip_breakpoints = configuration
                    .get("skipBreakpoints")
                    .and_then(Json::as_bool)
                    .unwrap_or(self.skip_breakpoints);
                self.debugger_statements = configuration
                    .get("shouldPauseOnDebuggerStatement")
                    .and_then(Json::as_bool)
                    .unwrap_or(self.debugger_statements);
                self.pause_on_exceptions = configuration
                    .get("pauseOnExceptions")
                    .and_then(Json::as_bool)
                    .unwrap_or(self.pause_on_exceptions);
                self.ignore_caught = configuration
                    .get("ignoreCaughtExceptions")
                    .and_then(Json::as_bool)
                    .unwrap_or(self.ignore_caught);
                let mode = if self.pause_on_exceptions {
                    if self.ignore_caught {
                        PauseOnExceptions::Uncaught
                    } else {
                        PauseOnExceptions::All
                    }
                } else {
                    PauseOnExceptions::None
                };
                ctx.vm().debugger().unwrap().set_pause_on_exceptions(mode);
            }
            _ => return Err(unsupported()),
        }
        Ok(Some(response))
    }

    fn target_request(
        &mut self,
        inspector: &Inspector,
        ctx: Ctx<'_>,
        request: Request<'_>,
    ) -> Response {
        let unsupported = || request.unsupported();
        let mut response = json!({});
        match request.method {
            "attach" => {
                response =
                    json!({"type":"tabAttached","threadActor":"thread","consoleActor":"console"})
            }
            "detach" => {
                self.detach_owner(inspector, ctx);
                self.handles.clear();
                self.frames.clear();
                self.environments.clear();
                self.iterators.clear();
                self.heap_graph = None;
            }
            "listFrames" => response = json!({"frames":[]}),
            _ => return Err(unsupported()),
        }
        Ok(Some(response))
    }

    fn thread_request(
        &mut self,
        inspector: &Inspector,
        ctx: Ctx<'_>,
        pause: Option<&DebuggerPauseInfo<'_>>,
        request: Request<'_>,
    ) -> Response {
        let packet = request.packet;
        let bad = |message: &str| ("badParameterType", message.to_owned());
        let wrong = |message: &str| ("wrongState", message.to_owned());
        let unsupported = || request.unsupported();
        let mut response = json!({});
        match request.method {
            "attach" => {
                self.claim(inspector).map_err(|e| wrong(&e))?;
                self.legacy_thread = true;
                if let Some(state) = &self.paused_state {
                    self.send(
                        "thread",
                        json!({
                            "type": "paused", "why": state["why"], "frame": state["frame"],
                        }),
                    );
                }
            }
            "detach" => {
                self.detach_owner(inspector, ctx);
            }
            "sources" => {
                response = json!({"sources":(0..inspector.sources.borrow().len())
                    .map(|index| self.source(inspector,ctx,index)).collect::<Vec<_>>()})
            }
            "frames" => {
                if pause.is_none() {
                    return Err(wrong("Thread is running"));
                }
                let start = packet["start"].as_u64().unwrap_or(0) as usize;
                let count = packet["count"].as_u64().unwrap_or(self.frames.len() as u64) as usize;
                response = json!({"frames":self.frames.iter().skip(start).take(count).collect::<Vec<_>>()});
            }
            "interrupt" => {
                if pause.is_some() {
                    return Err(wrong("Thread is already paused"));
                }
                if packet.get("when").is_some_and(|when| when != "onNext") {
                    return Err((
                        "unsupported",
                        "Only onNext interruption is supported".into(),
                    ));
                }
                self.claim(inspector).map_err(|e| wrong(&e))?;
                ctx.vm()
                    .debugger()
                    .unwrap()
                    .request_pause_on_next_bytecode_execution();
            }
            "resume" => {
                if inspector.owner.get() != Some(self.peer.id) {
                    return Err(wrong("Connection does not own execution control"));
                }
                if pause.is_none() {
                    return Err(wrong("Thread is running"));
                }
                let mode = match packet["resumeLimit"]["type"].as_str() {
                    None => ResumeMode::Continue,
                    Some("step") => ResumeMode::StepInto,
                    Some("next" | "break") => ResumeMode::StepOver,
                    Some("finish") => ResumeMode::StepOut,
                    Some(_) => return Err(bad("Unknown resumeLimit type")),
                };
                if let Some(frame) = packet["frameActorID"].as_str()
                    && self
                        .frames
                        .first()
                        .and_then(|frame| frame["actor"].as_str())
                        != Some(frame)
                {
                    return Err(("unsupported", "Stepping requires the youngest frame".into()));
                }
                ctx.vm().debugger().unwrap().continue_execution(mode);
                self.resumed();
            }
            "skipBreakpoints" => {
                self.skip_breakpoints = packet["skip"]
                    .as_bool()
                    .ok_or_else(|| bad("skip must be boolean"))?
            }
            "getAvailableEventBreakpoints" => response = json!({"value":[]}),
            _ => return Err(unsupported()),
        }
        Ok(Some(response))
    }

    fn blackboxing_request(&mut self, request: Request<'_>) -> Response {
        let method = request.method;
        let packet = request.packet;
        let bad = |message: &str| ("badParameterType", message.to_owned());
        let unsupported = || request.unsupported();
        let response = json!({});
        match request.method {
            "blackbox" | "unblackbox" => {
                let url = packet["url"]
                    .as_str()
                    .ok_or_else(|| bad("url must be a string"))?;
                let ranges = packet["range"]
                    .as_array()
                    .ok_or_else(|| bad("range must be an array"))?;
                if !ranges.is_empty() {
                    return Err((
                        "unsupported",
                        "Partial-source blackboxing is unavailable".into(),
                    ));
                }
                if method == "blackbox" {
                    if self.blackboxed.len() >= 1024 {
                        return Err(("resourceLimit", "Blackboxed source limit is 1024".into()));
                    }
                    self.blackboxed.insert(url.into());
                } else {
                    self.blackboxed.remove(url);
                }
            }
            _ => return Err(unsupported()),
        }
        Ok(Some(response))
    }

    fn breakpoints_request(
        &mut self,
        inspector: &Inspector,
        ctx: Ctx<'_>,
        request: Request<'_>,
    ) -> Response {
        let method = request.method;
        let packet = request.packet;
        let bad = |message: &str| ("badParameterType", message.to_owned());
        let wrong = |message: &str| ("wrongState", message.to_owned());
        let unsupported = || request.unsupported();
        let response = json!({});
        match request.method {
            "setBreakpoint" | "removeBreakpoint" => {
                let location = &packet["location"];
                let url = if let Some(url) = location["sourceUrl"].as_str() {
                    url.to_owned()
                } else if let Some(actor) = location["sourceId"].as_str() {
                    let index = actor
                        .strip_prefix("source")
                        .and_then(|index| index.parse::<usize>().ok())
                        .ok_or_else(|| bad("Invalid sourceId"))?;
                    inspector
                        .sources
                        .borrow()
                        .get(index)
                        .ok_or_else(|| bad("Unknown sourceId"))?
                        .url
                        .clone()
                } else {
                    return Err(bad("location.sourceUrl or sourceId is required"));
                };
                let line = location["line"]
                    .as_u64()
                    .and_then(|n| u32::try_from(n).ok())
                    .filter(|n| *n > 0)
                    .ok_or_else(|| bad("line must be a positive uint32"))?;
                let column = match location.get("column").filter(|value| !value.is_null()) {
                    Some(column) => Some(
                        column
                            .as_u64()
                            .and_then(|n| u32::try_from(n).ok())
                            .filter(|n| *n < u32::MAX)
                            .ok_or_else(|| bad("column must be uint32 below UINT32_MAX"))?,
                    ),
                    None => None,
                };
                let location = backend::BreakpointLocation { url, line, column };
                if method == "removeBreakpoint" {
                    self.claim(inspector).map_err(|e| wrong(&e))?;
                    self.breakpoints.remove(ctx, &location);
                } else {
                    let options = &packet["options"];
                    if options
                        .get("logValue")
                        .is_some_and(|value| !value.is_null())
                        || options["showStacktrace"].as_bool() == Some(true)
                    {
                        return Err(("unsupported", "Logpoints are unavailable".into()));
                    }
                    let condition = match options.get("condition") {
                        None | Some(Json::Null) => None,
                        Some(Json::String(condition)) => Some(condition.clone()),
                        Some(_) => return Err(bad("condition must be a string")),
                    };
                    self.claim(inspector).map_err(|e| wrong(&e))?;
                    self.breakpoints
                        .set(ctx, &inspector.sources.borrow(), location, condition)
                        .map_err(|error| bad(&error))?;
                }
            }
            _ => return Err(unsupported()),
        }
        Ok(Some(response))
    }

    fn console_request(
        &mut self,
        inspector: &Inspector,
        ctx: Ctx<'_>,
        pause: Option<&DebuggerPauseInfo<'_>>,
        request: Request<'_>,
    ) -> Response {
        let actor = request.actor;
        let method = request.method;
        let packet = request.packet;
        let bad = |message: &str| ("badParameterType", message.to_owned());
        let wrong = |message: &str| ("wrongState", message.to_owned());
        let unsupported = || request.unsupported();
        let mut response = json!({});
        match request.method {
            "startListeners" => {
                self.legacy_console = true;
                response =
                    json!({"startedListeners":["ConsoleAPI"],"traits":{"evaluateJSAsync":true}});
            }
            "stopListeners" => self.legacy_console = false,
            "getCachedMessages" => {
                let messages: Vec<_> = inspector
                    .console
                    .borrow()
                    .iter()
                    .map(|(_, message)| message.clone())
                    .collect();
                response = json!({"messages": messages});
            }
            "clearMessagesCache" => {
                inspector.console.borrow_mut().clear();
                self.sent_console = 0;
            }
            "evaluateJSAsync" | "evaluateJS" => {
                if !packet["mapped"].is_null() && !packet["mapped"].is_object() {
                    return Err(bad("mapped must be an object"));
                }
                for key in ["await", "awaitResultWrapped"] {
                    if !packet["mapped"][key].is_null() && !packet["mapped"][key].is_boolean() {
                        return Err(bad("Mapped await options must be booleans"));
                    }
                }
                if !packet["frameActor"].is_null() && !packet["frameActor"].is_string() {
                    return Err(bad("frameActor must be a string"));
                }
                if packet["eager"].as_bool().unwrap_or(false) {
                    return Err((
                        "unsupported",
                        "Side-effect-free eager evaluation is unavailable".into(),
                    ));
                }
                let text = packet["text"]
                    .as_str()
                    .ok_or_else(|| bad("text must be a string"))?;
                let frame = if let Some(actor) = packet["frameActor"].as_str() {
                    Some(
                        self.frame_index(actor)
                            .ok_or_else(|| ("noSuchActor", "Unknown or expired frame".into()))?,
                    )
                } else {
                    None
                };
                if frame.is_some() && pause.is_none() {
                    return Err(wrong("Frame evaluation requires a pause"));
                }
                if self.evaluations.len() >= 64 {
                    return Err((
                        "resourceLimit",
                        "At most 64 console evaluations may wait for promises".into(),
                    ));
                }
                let id = format!("evaluation{}", self.next_evaluation);
                self.next_evaluation += 1;
                let asynchronous = method == "evaluateJSAsync";
                if asynchronous {
                    self.send(actor, json!({"resultID":id}));
                }
                let result = backend::evaluate(ctx, pause, frame, text);
                let (value, thrown) = match result {
                    Ok(value) => (value, false),
                    Err(error) => (error.value(), true),
                };
                if asynchronous
                    && !thrown
                    && packet["mapped"]["await"] == true
                    && let Some(promise) = Promise::from_value(Value::from_raw(ctx, value))
                {
                    let weak =
                        super::current(ctx).map(|inspector| std::rc::Rc::downgrade(&inspector));
                    let settled =
                        Function::new(ctx, "inspectorEvaluationSettled", 0, move |args| {
                            if let Some(inspector) = weak.as_ref().and_then(std::rc::Weak::upgrade)
                            {
                                inspector.evaluations_dirty.set(true);
                                inspector.transport.inbox.notify.notify_one();
                            }
                            Ok(args.ctx().undefined())
                        })
                        .map_err(|error| ("unknownError", error.to_string()))?;
                    promise
                        .observe(settled.clone(), settled)
                        .map_err(|error| ("unknownError", error.to_string()))?;
                    self.evaluations.push(PendingEvaluation {
                        id,
                        input: text.to_owned(),
                        promise: Persistent::save(promise.as_value()),
                        wrapped: packet["mapped"]["awaitResultWrapped"] == true,
                    });
                    return Ok(None);
                }
                let mut result =
                    self.evaluation_result(ctx, &id, text, value, thrown, frame.is_some());
                self.flush_resources(inspector, ctx);
                result["timestamp"] = json!(timestamp());
                if asynchronous {
                    self.send(actor, result);
                    return Ok(None);
                }
                response = result;
            }
            _ => return Err(unsupported()),
        }
        Ok(Some(response))
    }

    fn evaluation_result(
        &mut self,
        ctx: Ctx<'_>,
        id: &str,
        input: &str,
        value: api::Value,
        thrown: bool,
        paused: bool,
    ) -> Json {
        match self.handles.describe(ctx, value, paused) {
            Ok(value) => {
                let grip = rdp_values::grip(value);
                json!({
                    "type": "evaluationResult",
                    "timestamp": timestamp(),
                    "resultID": id,
                    "input": input,
                    "result": if thrown { Json::Null } else { grip.clone() },
                    "exception": if thrown { grip } else { Json::Null },
                    "hasException": thrown,
                    "exceptionMessage": null,
                    "helperResult": null,
                })
            }
            Err(message) => json!({
                "type": "evaluationResult", "resultID": id, "timestamp": timestamp(),
                "error": "resourceLimit", "message": message,
            }),
        }
    }

    pub fn flush_evaluations(&mut self, ctx: Ctx<'_>) {
        for evaluation in std::mem::take(&mut self.evaluations) {
            let result = backend::awaited_result(ctx, &evaluation.promise, evaluation.wrapped);
            let packet = match result {
                Ok(None) => {
                    self.evaluations.push(evaluation);
                    continue;
                }
                Ok(Some((value, thrown))) => self.evaluation_result(
                    ctx,
                    &evaluation.id,
                    &evaluation.input,
                    value,
                    thrown,
                    false,
                ),
                Err(message) => json!({
                    "type": "evaluationResult", "resultID": evaluation.id,
                    "timestamp": timestamp(), "error": "awaitResultError", "message": message,
                }),
            };
            self.send("console", packet);
        }
    }

    fn memory_request(&mut self, ctx: Ctx<'_>, request: Request<'_>) -> Response {
        let packet = request.packet;
        let bad = |message: &str| ("badParameterType", message.to_owned());
        let wrong = |message: &str| ("wrongState", message.to_owned());
        let unsupported = || request.unsupported();
        let mut response = json!({});
        match request.method {
            "attach" => {
                self.memory_attached = true;
                response = json!({"type": "attached"});
            }
            "detach" => {
                self.memory_attached = false;
                self.heap_graph = None;
                self.heap_snapshot = None;
                response = json!({"type": "detached"});
            }
            "getState" => {
                let state = if self.memory_attached {
                    "attached"
                } else {
                    "detached"
                };
                response = json!({"state": state});
            }
            "forceGarbageCollection" | "forceCycleCollection" => ctx.vm().heap().collect_garbage(),
            "measure" => {
                let statistics = ctx.heap_statistics();
                response = json!({
                    "total": statistics.used + statistics.external,
                    "heapTotal": statistics.total,
                    "heapUsed": statistics.used,
                    "external": statistics.external,
                    "arrayBuffers": statistics.array_buffers,
                });
            }
            "takeCensus" => {
                response =
                    backend::heap_json(ctx, false).map_err(|error| ("unknownError", error))?;
            }
            "getHeapGraph" => {
                let graph = super::memory::HeapGraph::capture(ctx)
                    .map_err(|error| ("resourceLimit", error))?;
                response = json!({"nodes": graph.nodes});
                self.heap_graph = Some(graph);
            }
            "getRetainingPath" => {
                let id = packet["nodeId"]
                    .as_u64()
                    .ok_or_else(|| bad("nodeId must be uint64"))?;
                let graph = self
                    .heap_graph
                    .as_ref()
                    .ok_or_else(|| wrong("Capture getHeapGraph first"))?;
                let path = graph
                    .retaining_path(id)
                    .ok_or_else(|| bad("Unknown snapshot node"))?;
                response = json!({"path": path});
            }
            "releaseHeapGraph" => self.heap_graph = None,
            "saveHeapSnapshot" => {
                if !packet["boundaries"].is_null()
                    && !packet["boundaries"]
                        .as_object()
                        .is_some_and(|value| value.is_empty())
                {
                    return Err(("unsupported", "Heap snapshots capture the entire runtime; custom boundaries are unavailable".into()));
                }
                let graph = super::memory::HeapGraph::capture(ctx)
                    .map_err(|error| ("resourceLimit", error))?;
                let bytes = super::heap_snapshot::serialize(&graph)
                    .map_err(|error| ("resourceLimit", error))?;
                let time = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                let id = format!("{}{}-{}", time, self.peer.id, self.next_snapshot);
                self.next_snapshot += 1;
                response = json!({"snapshotId": id});
                self.heap_snapshot = Some((id, bytes.into()));
            }
            "startRecordingAllocations"
            | "stopRecordingAllocations"
            | "getAllocations"
            | "getAllocationsSettings" => {
                return Err((
                    "unsupported",
                    "LibGC does not expose allocation stack recording or allocation event hooks"
                        .into(),
                ));
            }
            _ => return Err(unsupported()),
        }
        Ok(Some(response))
    }

    fn heap_snapshot_request(&mut self, request: Request<'_>) -> Response {
        if request.method != "transferHeapSnapshot" {
            return Err(request.unsupported());
        }
        let id = request.packet["snapshotId"]
            .as_str()
            .ok_or_else(|| ("badParameterType", "snapshotId must be a string".into()))?;
        let (_, bytes) = self
            .heap_snapshot
            .as_ref()
            .filter(|(saved, _)| saved == id)
            .ok_or_else(|| ("noSuchSnapshot", "Unknown or expired heap snapshot".into()))?;
        self.peer
            .send_heap_snapshot(bytes.clone())
            .map_err(|error| ("resourceLimit", error.to_owned()))?;
        Ok(None)
    }

    fn source_request(
        &mut self,
        inspector: &Inspector,
        pause: Option<&DebuggerPauseInfo<'_>>,
        request: Request<'_>,
    ) -> Response {
        let actor = request.actor;
        let method = request.method;
        let packet = request.packet;
        let bad = |message: &str| ("badParameterType", message.to_owned());
        let unsupported = || request.unsupported();
        let mut response = json!({});
        {
            let index = actor
                .strip_prefix("source")
                .and_then(|i| i.parse::<usize>().ok())
                .filter(|i| *i < inspector.sources.borrow().len())
                .ok_or_else(|| ("noSuchActor", "Unknown source actor".into()))?;
            let sources = inspector.sources.borrow();
            let source = &sources[index];
            match method {
                "source" => {
                    response = json!({"source":source.text,"contentType":"text/javascript"})
                }
                "setPausePoints" => {
                    let lines = packet["pausePoints"]
                        .as_object()
                        .ok_or_else(|| bad("pausePoints must be an object"))?;
                    let mut points = HashMap::new();
                    for (line, columns) in lines {
                        let line = line
                            .parse::<u32>()
                            .map_err(|_| bad("Pause point lines must be uint32"))?;
                        let columns = columns
                            .as_object()
                            .ok_or_else(|| bad("Pause point columns must be an object"))?;
                        for (column, flags) in columns {
                            let column = column
                                .parse::<u32>()
                                .map_err(|_| bad("Pause point columns must be uint32"))?;
                            let flags = flags
                                .as_u64()
                                .filter(|flags| *flags <= 3)
                                .ok_or_else(|| bad("Pause point flags must be 0, 1, 2 or 3"))?;
                            if points.len() >= 16_384 {
                                return Err((
                                    "resourceLimit",
                                    "Pause point limit is 16384 per source".into(),
                                ));
                            }
                            points.insert((line, column), flags as u8);
                        }
                    }
                    self.pause_points.insert(source.identity.clone(), points);
                }
                "blackbox" | "unblackbox" => {
                    if packet.get("range").is_some_and(|range| !range.is_null()) {
                        return Err((
                            "unsupported",
                            "Partial-source blackboxing is unavailable".into(),
                        ));
                    }
                    if method == "blackbox" {
                        self.blackboxed.insert(source.url.clone());
                    } else {
                        self.blackboxed.remove(&source.url);
                    }
                    response = json!({"pausedInSource":pause.and_then(|pause|pause.source_range.as_ref())
                            .is_some_and(|range|Rc::ptr_eq(&range.code,&source.code))});
                }
                "getBreakableLines" => {
                    let lines: HashSet<_> =
                        source.positions().iter().map(|(line, _)| *line).collect();
                    let mut lines: Vec<_> = lines.into_iter().collect();
                    lines.sort_unstable();
                    response = json!({"lines":lines});
                }
                "getBreakpointPositionsCompressed" => {
                    let query = &packet["query"];
                    let bound = |end: &str, coordinate: &str, default| {
                        query[end][coordinate]
                            .as_u64()
                            .and_then(|value| u32::try_from(value).ok())
                            .unwrap_or(default)
                    };
                    let start = (bound("start", "line", 0), bound("start", "column", 0));
                    let end = (
                        bound("end", "line", u32::MAX),
                        bound("end", "column", u32::MAX),
                    );
                    let mut positions: std::collections::BTreeMap<u32, Vec<u32>> =
                        std::collections::BTreeMap::new();
                    for (line, column) in source.positions().iter().copied() {
                        if (line, column) >= start && (line, column) < end {
                            positions.entry(line).or_default().push(column);
                        }
                    }
                    response = json!({"positions":positions});
                }
                _ => return Err(unsupported()),
            }
        }
        Ok(Some(response))
    }

    fn frame_request(
        &mut self,
        ctx: Ctx<'_>,
        pause: Option<&DebuggerPauseInfo<'_>>,
        request: Request<'_>,
    ) -> Response {
        let actor = request.actor;
        let method = request.method;
        let wrong = |message: &str| ("wrongState", message.to_owned());
        let unsupported = || request.unsupported();
        let mut response = json!({});
        {
            let pause = pause.ok_or_else(|| wrong("Frame expired"))?;
            let index = self.frame_index(actor).unwrap();
            match method {
                "getEnvironment" => {
                    let scopes = backend::scopes(ctx, pause, index, &mut self.handles)
                        .map_err(|e| ("unknownError", e))?;
                    let mut parent = Json::Null;
                    for (depth, scope) in scopes.into_iter().enumerate().rev() {
                        let mut scope = rdp_values::scope(scope);
                        let actor = format!("environment{}_{}_{}", self.epoch, index, depth);
                        scope["actor"] = json!(actor);
                        scope["parent"] = parent;
                        self.environments.insert(actor, scope.clone());
                        parent = scope;
                    }
                    response = json!({"environment":parent});
                }
                _ => return Err(unsupported()),
            }
        }
        Ok(Some(response))
    }

    fn environment_request(&mut self, request: Request<'_>) -> Response {
        let actor = request.actor;
        let unsupported = || request.unsupported();
        let mut response = json!({});
        match request.method {
            "bindings" => response = json!({"bindings":self.environments[actor]["bindings"]}),
            _ => return Err(unsupported()),
        }
        Ok(Some(response))
    }

    fn iterator_request(&mut self, request: Request<'_>) -> Response {
        let actor = request.actor;
        let method = request.method;
        let packet = request.packet;
        let bad = |message: &str| ("badParameterType", message.to_owned());
        let wrong = |message: &str| ("wrongState", message.to_owned());
        let unsupported = || request.unsupported();
        let mut response = json!({});
        match request.method {
            "release" => {
                self.iterators.remove(actor);
            }
            "slice" | "all" => {
                let values = &self.iterators[actor].0;
                if let Some(symbols) = values.as_array() {
                    let start = if method == "all" {
                        0
                    } else {
                        packet["start"].as_u64().unwrap_or(0) as usize
                    };
                    let count = packet["count"].as_u64().unwrap_or(symbols.len() as u64) as usize;
                    return Ok(Some(json!({
                        "ownSymbols": symbols.iter().skip(start).take(count).collect::<Vec<_>>()
                    })));
                }
                let properties = values
                    .as_object()
                    .ok_or_else(|| wrong("Iterator is invalid"))?;
                let start = if method == "all" {
                    0
                } else {
                    packet["start"].as_u64().unwrap_or(0) as usize
                };
                let count = packet["count"].as_u64().unwrap_or(properties.len() as u64) as usize;
                let properties: serde_json::Map<_, _> = properties
                    .iter()
                    .skip(start)
                    .take(count)
                    .map(|(name, value)| (name.clone(), value.clone()))
                    .collect();
                response = json!({"ownProperties":properties});
            }
            "names" => {
                let indexes = packet["indexes"]
                    .as_array()
                    .ok_or_else(|| bad("indexes must be an array"))?;
                let properties = self.iterators[actor]
                    .0
                    .as_object()
                    .ok_or_else(|| wrong("Iterator is invalid"))?;
                let mut names = Vec::new();
                for index in indexes {
                    let index = index
                        .as_u64()
                        .ok_or_else(|| bad("indexes must contain integers"))?;
                    if let Some(name) = properties.keys().nth(index as usize) {
                        names.push(name);
                    }
                }
                response = json!({"names":names});
            }
            _ => return Err(unsupported()),
        }
        Ok(Some(response))
    }

    fn object_request(&mut self, ctx: Ctx<'_>, request: Request<'_>) -> Response {
        let actor = request.actor;
        let packet = request.packet;
        let wrong = |message: &str| ("wrongState", message.to_owned());
        let unsupported = || request.unsupported();
        let mut response = json!({});
        match request.method {
            "release" => {
                self.handles.release(actor);
            }
            "enumProperties" | "enumSymbols" | "enumEntries" => {
                if self.iterators.len() >= 256 {
                    return Err((
                        "resourceLimit",
                        "Release property iterators before creating more".into(),
                    ));
                }
                if request.method == "enumEntries"
                    || packet["options"]["enumEntries"].as_bool() == Some(true)
                {
                    let collection = self
                        .handles
                        .collection(ctx, actor, usize::MAX)
                        .map_err(|error| ("inspectionError", error))?
                        .ok_or_else(|| {
                            (
                                "unsupported",
                                "Only Map and Set entries are available".into(),
                            )
                        })?;
                    let entries: serde_json::Map<_, _> = collection
                        .entries
                        .into_iter()
                        .enumerate()
                        .map(|(index, (key, value))| {
                            let value = if let Some(key) = key {
                                json!({"type":"mapEntry","preview":{
                                    "key":rdp_values::grip(key),"value":rdp_values::grip(value)
                                }})
                            } else {
                                rdp_values::grip(value)
                            };
                            (index.to_string(), json!({"enumerable":true,"value":value}))
                        })
                        .collect();
                    let iterator = format!("iterator{}", self.next_iterator);
                    self.next_iterator += 1;
                    response = json!({"iterator":{
                        "actor":iterator,"type":"propertyIterator","count":entries.len()
                    }});
                    self.iterators
                        .insert(iterator, (json!(entries), self.handles.pause_scoped(actor)));
                    return Ok(Some(response));
                }
                let properties = rdp_values::properties(
                    self.handles
                        .properties(ctx, actor)
                        .map_err(|e| ("inspectionError", e))?,
                );
                if request.method == "enumSymbols" {
                    let symbols = properties["ownSymbols"].clone();
                    let iterator = format!("iterator{}", self.next_iterator);
                    self.next_iterator += 1;
                    response = json!({"iterator":{
                        "actor":iterator,"type":"symbolIterator","count":symbols.as_array().map_or(0,Vec::len)
                    }});
                    self.iterators
                        .insert(iterator, (symbols, self.handles.pause_scoped(actor)));
                    return Ok(Some(response));
                }
                let mut properties = properties["ownProperties"]
                    .as_object()
                    .cloned()
                    .ok_or_else(|| wrong("Cannot enumerate object"))?;
                let options = &packet["options"];
                properties.retain(|name, _| {
                    let indexed = name
                        .parse::<u32>()
                        .is_ok_and(|index| index < u32::MAX && index.to_string() == *name);
                    !(options["ignoreIndexedProperties"]
                        .as_bool()
                        .unwrap_or(false)
                        && indexed
                        || options["ignoreNonIndexedProperties"]
                            .as_bool()
                            .unwrap_or(false)
                            && !indexed)
                        && options["query"]
                            .as_str()
                            .is_none_or(|query| name.contains(query))
                });
                let iterator = format!("iterator{}", self.next_iterator);
                self.next_iterator += 1;
                response = json!({"iterator":{"actor":iterator,"type":"propertyIterator","count":properties.len()}});
                self.iterators.insert(
                    iterator,
                    (json!(properties), self.handles.pause_scoped(actor)),
                );
            }
            "prototype" => {
                let prototype = self
                    .handles
                    .prototype(ctx, actor)
                    .map_err(|error| ("inspectionError", error))?;
                response = json!({"prototype":rdp_values::grip(prototype)});
            }
            "promiseState" => {
                let (state, value) = self
                    .handles
                    .promise_state(ctx, actor)
                    .map_err(|error| ("inspectionError", error))?;
                let mut promise = json!({"state":state});
                if let Some(value) = value {
                    promise[if state == "fulfilled" {
                        "value"
                    } else {
                        "reason"
                    }] = rdp_values::grip(value);
                }
                response = json!({"promiseState":promise});
            }
            "proxySlots" => {
                let (target, handler) = self
                    .handles
                    .proxy_slots(ctx, actor)
                    .map_err(|error| ("inspectionError", error))?;
                response = json!({"proxyTarget":rdp_values::grip(target),"proxyHandler":rdp_values::grip(handler)});
            }
            "prototypeAndProperties" | "property" => {
                let properties = rdp_values::properties(
                    self.handles
                        .properties(ctx, actor)
                        .map_err(|e| ("inspectionError", e))?,
                );
                response = match request.method {
                    "property" => {
                        let name = packet["name"]
                            .as_str()
                            .ok_or_else(|| ("badParameterType", "name must be a string".into()))?;
                        json!({"descriptor":properties["ownProperties"][name]})
                    }
                    _ => properties,
                };
            }
            _ => return Err(unsupported()),
        }
        Ok(Some(response))
    }

    fn frame_index(&self, actor: &str) -> Option<usize> {
        self.frames.iter().find(|frame| frame["actor"] == actor)?;
        actor.rsplit_once('_')?.1.parse().ok()
    }

    pub fn accept_pause(
        &mut self,
        inspector: &Inspector,
        ctx: Ctx<'_>,
        pause: &DebuggerPauseInfo<'_>,
    ) -> bool {
        self.condition_error = None;
        if let Some(range) = &pause.source_range {
            let sources = inspector.sources.borrow();
            if let Some(source) = sources
                .iter()
                .find(|source| Rc::ptr_eq(&source.code, &range.code))
            {
                if pause.reason != PauseReason::Breakpoint && self.blackboxed.contains(&source.url)
                {
                    return false;
                }
                if pause.reason == PauseReason::Step
                    && self
                        .pause_points
                        .get(&source.identity)
                        .and_then(|points| {
                            points.get(&(
                                range.start.line,
                                source.utf16_column(
                                    range.start.line,
                                    range.start.column.saturating_sub(1),
                                ),
                            ))
                        })
                        .is_some_and(|flags| flags & 2 == 0)
                {
                    return false;
                }
            }
        }
        if pause.reason == PauseReason::Exception && self.skip_breakpoints {
            return false;
        }
        if pause.reason == PauseReason::DebuggerStatement {
            return self.debugger_statements;
        }
        if pause.reason == PauseReason::Breakpoint {
            if self.skip_breakpoints {
                return false;
            }
            let (matches, error) = self.breakpoints.matches(ctx, pause);
            if let Some(error) = error {
                match self.handles.describe(ctx, error, true) {
                    Ok(error) => self.condition_error = Some(rdp_values::grip(error)),
                    Err(error) => {
                        self.error("thread", "resourceLimit", &error);
                        self.peer.close();
                    }
                }
            }
            return matches;
        }
        true
    }

    pub fn pause(
        &mut self,
        inspector: &Inspector,
        ctx: Ctx<'_>,
        pause: &DebuggerPauseInfo<'_>,
        reason: Option<&str>,
    ) {
        self.epoch += 1;
        self.frames.clear();
        for (index, frame) in pause.stack_trace.iter().enumerate() {
            let Some(range) = &frame.source_range else {
                continue;
            };
            inspector.record_source(Some(ctx), range.code.clone());
            let sources = inspector.sources.borrow();
            let Some(source_index) = sources
                .iter()
                .position(|source| Rc::ptr_eq(&source.code, &range.code))
            else {
                continue;
            };
            let context = pause.execution_context(index);
            let this_value = context.this_value.get();
            let this_value = if this_value.is_empty() {
                api::Value::UNDEFINED
            } else {
                this_value
            };
            let this_value = self
                .handles
                .describe(ctx, this_value, true)
                .map(rdp_values::grip)
                .unwrap_or_else(|error| json!({"type":"unavailable","message":error}));
            let checkpoint = self.handles.checkpoint();
            let arguments = context
                .arguments()
                .iter()
                .take(context.passed_argument_count.get() as usize)
                .map(|value| {
                    self.handles
                        .describe(ctx, value.get(), true)
                        .map(rdp_values::grip)
                })
                .collect::<Result<Vec<_>, _>>()
                .unwrap_or_else(|error| {
                    self.handles.rollback(checkpoint);
                    vec![json!({"type":"unavailable","message":error})]
                });
            self.frames.push(json!({
                "actor": format!("frame{}_{}",self.epoch,index),
                "type": "call",
                "state": "on-stack",
                "displayName": Utf16View::of_fly_string(&context.function_name()).to_utf8(),
                "arguments": arguments,
                "this": this_value,
                "where": {
                    "actor": format!("source{source_index}"),
                    "line": range.start.line,
                    "column": sources[source_index].utf16_column(
                        range.start.line,
                        range.start.column.saturating_sub(1),
                    ),
                },
                "oldest": index + 1 == pause.stack_trace.len(),
                "implementation": "interpreter",
            }));
        }
        self.flush_resources(inspector, ctx);
        let reason = reason.unwrap_or(match pause.reason {
            PauseReason::Entry => "interrupted",
            PauseReason::Breakpoint => "breakpoint",
            PauseReason::DebuggerStatement => "debuggerStatement",
            PauseReason::Exception => "exception",
            PauseReason::Step => "resumeLimit",
        });
        let mut why = if let Some(error) = self.condition_error.take() {
            json!({"type":"breakpointConditionThrown","message":"Breakpoint condition threw","exception":error})
        } else {
            json!({"type":reason})
        };
        if let Some(exception) = pause.exception {
            match self.handles.describe(ctx, exception, true) {
                Ok(grip) => why["exception"] = rdp_values::grip(grip),
                Err(error) => why["message"] = json!(error),
            }
        }
        let frame = self.frames.first().cloned().unwrap_or(Json::Null);
        if self.legacy_thread {
            self.send("thread", json!({"type":"paused","why":why,"frame":frame}));
        }
        self.paused_state = Some(json!({
            "resourceType": "thread-state", "state": "paused", "why": why, "frame": frame,
        }));
        self.pause_resource_sent = false;
        self.flush_resources(inspector, ctx);
    }

    pub fn resumed(&mut self) {
        self.paused_state = None;
        self.pause_resource_sent = false;
        if self.frames.is_empty() {
            return;
        }
        self.frames.clear();
        self.environments.clear();
        self.iterators.retain(|_, (_, paused)| !*paused);
        self.handles.clear_pause();
        if self.legacy_thread {
            self.send("thread", json!({"type":"resumed"}));
        }
        if self.resources.contains("thread-state") {
            self.resource(
                "thread-state",
                vec![json!({"resourceType":"thread-state","state":"resumed"})],
            );
        }
    }
}

use std::rc::Rc;
