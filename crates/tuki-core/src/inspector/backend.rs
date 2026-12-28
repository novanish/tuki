//! VM operations shared by inspector protocols. Everything here runs on the VM thread.

use std::{cell::OnceCell, collections::HashMap, rc::Rc};

use libjs_sys::libjs_rust::api::{
    self, DebuggerPauseInfo, Environment, GlobalEnvironment, ObjectEnvironment, ProgramType,
    SourceCode, UpdateOriginalBindings, Utf16View,
};
use serde_json::Value as Json;

use crate::values::{Ctx, Persistent, Promise, PromiseStatus, Value};

/// Read the native promise without invoking a replaceable `then` method. Firefox
/// wraps await results so that a final promise expression is not adopted twice.
pub(super) fn awaited_result(
    ctx: Ctx<'_>,
    promise: &Persistent,
    wrapped: bool,
) -> Result<Option<(api::Value, bool)>, String> {
    let promise: Promise = promise.restore(ctx).map_err(|error| error.to_string())?;
    if promise.status() == PromiseStatus::Pending {
        return Ok(None);
    }
    let value = promise.result();
    let thrown = promise.status() == PromiseStatus::Rejected;
    if thrown || !wrapped || value.is_undefined() {
        return Ok(Some((value.raw(), thrown)));
    }
    if !value.raw().is_object() || value.raw().as_object().is_proxy_object() {
        return Err("Expected a wrapped top-level await result".into());
    }
    let key = api::PropertyKey::from_utf8("devtoolsWrappedAwaitResultValue");
    let value = value
        .raw()
        .as_object()
        .internal_get_own_property(ctx.vm(), &key)
        .map_err(|_| "Cannot read the top-level await result")?
        .and_then(|descriptor| descriptor.value)
        .ok_or("Expected a data property in the top-level await result")?;
    Ok(Some((value, false)))
}

const MAX_HANDLES: usize = 4096;

pub(super) enum RemoteValue {
    Uninitialized,
    Undefined,
    Null,
    Boolean(bool),
    Number(f64),
    String(String),
    BigInt(String),
    Symbol(String),
    Object {
        handle: String,
        class: &'static str,
        preview: Option<CollectionPreview>,
    },
}

pub(super) struct CollectionPreview {
    pub map: bool,
    pub size: usize,
    pub entries: Vec<(Option<RemoteValue>, RemoteValue)>,
}

pub(super) struct Property {
    pub name: String,
    pub symbol: bool,
    pub value: Option<RemoteValue>,
    pub getter: Option<RemoteValue>,
    pub setter: Option<RemoteValue>,
    pub writable: bool,
    pub enumerable: bool,
    pub configurable: bool,
}

pub(super) struct ObjectProperties {
    pub properties: Vec<Property>,
    pub prototype: RemoteValue,
}

#[derive(Default)]
pub(super) struct Handles {
    next: u64,
    values: HashMap<String, (Persistent, bool)>,
}

impl Handles {
    pub fn clear(&mut self) {
        self.values.clear();
    }

    pub fn clear_pause(&mut self) {
        self.values.retain(|_, (_, paused)| !*paused);
    }

    pub fn release(&mut self, actor: &str) -> bool {
        self.values.remove(actor).is_some()
    }

    pub fn checkpoint(&self) -> u64 {
        self.next
    }

    pub fn rollback(&mut self, checkpoint: u64) {
        self.values.retain(|handle, _| {
            handle
                .strip_prefix("object")
                .and_then(|id| id.parse::<u64>().ok())
                .is_some_and(|id| id <= checkpoint)
        });
    }

    pub fn pause_scoped(&self, handle: &str) -> bool {
        self.values.get(handle).is_some_and(|(_, paused)| *paused)
    }

    pub fn contains(&self, actor: &str) -> bool {
        self.values.contains_key(actor)
    }

    pub fn describe(
        &mut self,
        ctx: Ctx<'_>,
        raw: api::Value,
        paused: bool,
    ) -> Result<RemoteValue, String> {
        self.describe_inner(ctx, raw, paused, true)
    }

    fn describe_inner(
        &mut self,
        ctx: Ctx<'_>,
        raw: api::Value,
        paused: bool,
        preview: bool,
    ) -> Result<RemoteValue, String> {
        if raw.is_empty() {
            return Ok(RemoteValue::Uninitialized);
        }
        if raw.is_undefined() {
            return Ok(RemoteValue::Undefined);
        }
        if raw.is_null() {
            return Ok(RemoteValue::Null);
        }
        let value = Value::from_raw(ctx, raw);
        if let Some(boolean) = value.as_bool() {
            return Ok(RemoteValue::Boolean(boolean));
        }
        if let Some(number) = value.as_number() {
            return Ok(RemoteValue::Number(number));
        }
        if raw.is_string() {
            return Ok(RemoteValue::String(
                value.to_string().map_err(|error| error.to_string())?,
            ));
        }
        if raw.is_bigint() {
            return Ok(RemoteValue::BigInt(
                value.to_string().map_err(|error| error.to_string())?,
            ));
        }
        if raw.is_symbol() {
            let description = raw.as_symbol().descriptive_string();
            return Ok(RemoteValue::Symbol(
                Utf16View::of_string(&description).to_utf8(),
            ));
        }
        let class = raw.as_object().class().name;
        for (handle, (existing, existing_paused)) in &mut self.values {
            let existing: Value = existing.restore(ctx).map_err(|error| error.to_string())?;
            if existing.strict_equals(&value) {
                *existing_paused &= paused;
                return Ok(RemoteValue::Object {
                    handle: handle.clone(),
                    class,
                    preview: None,
                });
            }
        }
        if self.values.len() >= MAX_HANDLES {
            return Err("Remote object limit reached; release objects or reconnect".into());
        }
        self.next += 1;
        let handle = format!("object{}", self.next);
        self.values
            .insert(handle.clone(), (Persistent::save(value), paused));
        let checkpoint = self.checkpoint();
        let collection = if preview {
            match self.collection(ctx, &handle, 10) {
                Ok(collection) => collection,
                Err(_) => {
                    self.rollback(checkpoint);
                    None
                }
            }
        } else {
            None
        };
        Ok(RemoteValue::Object {
            handle,
            class,
            preview: collection,
        })
    }

    fn restore<'js>(&self, ctx: Ctx<'js>, actor: &str) -> Result<(Value<'js>, bool), String> {
        let (persistent, paused) = self.values.get(actor).ok_or("Unknown object actor")?;
        let value = persistent.restore(ctx).map_err(|error| error.to_string())?;
        Ok((value, *paused))
    }

    pub fn prototype(&mut self, ctx: Ctx<'_>, actor: &str) -> Result<RemoteValue, String> {
        let (value, paused) = self.restore(ctx, actor)?;
        let object = value.raw().as_object();
        if object.is_proxy_object() {
            return Err("Inspecting a proxy prototype would execute user traps".into());
        }
        let prototype = object
            .internal_get_prototype_of(ctx.vm())
            .map_err(|_| "Cannot inspect prototype")?;
        self.describe(
            ctx,
            prototype.map_or(api::Value::NULL, api::Value::from_object),
            paused,
        )
    }

    pub fn promise_state(
        &mut self,
        ctx: Ctx<'_>,
        actor: &str,
    ) -> Result<(&'static str, Option<RemoteValue>), String> {
        let (value, paused) = self.restore(ctx, actor)?;
        let promise = value
            .raw()
            .as_object()
            .downcast::<api::Promise>()
            .ok_or("Object is not a Promise")?;
        let state = match promise.state() {
            api::PromiseState::Pending => return Ok(("pending", None)),
            api::PromiseState::Fulfilled => "fulfilled",
            api::PromiseState::Rejected => "rejected",
        };
        Ok((state, Some(self.describe(ctx, promise.result(), paused)?)))
    }

    pub fn proxy_slots(
        &mut self,
        ctx: Ctx<'_>,
        actor: &str,
    ) -> Result<(RemoteValue, RemoteValue), String> {
        let (value, paused) = self.restore(ctx, actor)?;
        let proxy = value
            .raw()
            .as_object()
            .downcast::<api::ProxyObject>()
            .ok_or("Object is not a Proxy")?;
        let checkpoint = self.checkpoint();
        let result = (|| {
            if proxy.is_revoked() {
                return Ok((RemoteValue::Null, RemoteValue::Null));
            }
            Ok((
                self.describe(ctx, api::Value::from_object(proxy.target()), paused)?,
                self.describe(ctx, api::Value::from_object(proxy.handler()), paused)?,
            ))
        })();
        if result.is_err() {
            self.rollback(checkpoint);
        }
        result
    }

    pub fn collection(
        &mut self,
        ctx: Ctx<'_>,
        actor: &str,
        limit: usize,
    ) -> Result<Option<CollectionPreview>, String> {
        let (value, paused) = self.restore(ctx, actor)?;
        let object = value.raw().as_object();
        let checkpoint = self.checkpoint();
        let result = (|| {
            let mut entries = Vec::new();
            if let Some(map) = object.downcast::<api::Map>() {
                if map.map_size() > MAX_HANDLES && limit > MAX_HANDLES {
                    return Err("Map has more than 4096 entries".into());
                }
                let iterator = map.begin();
                while !iterator.is_end() && entries.len() < limit {
                    let entry = iterator.current();
                    entries.push((
                        Some(self.describe_inner(ctx, entry.key, paused, false)?),
                        self.describe_inner(ctx, entry.value, paused, false)?,
                    ));
                    iterator.advance();
                }
                return Ok(Some(CollectionPreview {
                    map: true,
                    size: map.map_size(),
                    entries,
                }));
            }
            if let Some(set) = object.downcast::<api::Set>() {
                if set.set_size() > MAX_HANDLES && limit > MAX_HANDLES {
                    return Err("Set has more than 4096 entries".into());
                }
                let iterator = set.begin();
                while !iterator.is_end() && entries.len() < limit {
                    entries.push((
                        None,
                        self.describe_inner(ctx, iterator.current(), paused, false)?,
                    ));
                    iterator.advance();
                }
                return Ok(Some(CollectionPreview {
                    map: false,
                    size: set.set_size(),
                    entries,
                }));
            }
            Ok(None)
        })();
        if result.is_err() {
            self.rollback(checkpoint);
        }
        result
    }

    pub fn properties(&mut self, ctx: Ctx<'_>, actor: &str) -> Result<ObjectProperties, String> {
        let checkpoint = self.checkpoint();
        let result = self.properties_inner(ctx, actor);
        if result.is_err() {
            self.rollback(checkpoint);
        }
        result
    }

    fn properties_inner(&mut self, ctx: Ctx<'_>, actor: &str) -> Result<ObjectProperties, String> {
        let (persistent, paused) = self.values.get(actor).ok_or("Unknown object actor")?;
        let paused = *paused;
        let value: Value = persistent.restore(ctx).map_err(|error| error.to_string())?;
        let object = value.raw().as_object();
        if object.is_proxy_object() {
            return Err("Inspecting proxy properties would execute user traps".into());
        }
        let keys = object
            .internal_own_property_keys(ctx.vm())
            .map_err(|_| "Cannot enumerate properties")?;
        if keys.values().len() > MAX_HANDLES {
            return Err("Object has more than 4096 own properties".into());
        }
        let mut properties = Vec::new();
        for key in keys.values().iter() {
            let key =
                api::PropertyKey::from_value(ctx.vm(), *key).map_err(|_| "Invalid property key")?;
            let Some(descriptor) = object
                .internal_get_own_property(ctx.vm(), &key)
                .map_err(|_| "Cannot read property descriptor")?
            else {
                continue;
            };
            properties.push(Property {
                name: Utf16View::of_string(&key.to_utf16_string()).to_utf8(),
                symbol: key.is_symbol(),
                value: descriptor
                    .value
                    .map(|value| self.describe(ctx, value, paused))
                    .transpose()?,
                getter: descriptor
                    .get
                    .map(|getter| {
                        self.describe(
                            ctx,
                            getter.map_or(api::Value::UNDEFINED, api::Value::from_object),
                            paused,
                        )
                    })
                    .transpose()?,
                setter: descriptor
                    .set
                    .map(|setter| {
                        self.describe(
                            ctx,
                            setter.map_or(api::Value::UNDEFINED, api::Value::from_object),
                            paused,
                        )
                    })
                    .transpose()?,
                writable: descriptor.writable.unwrap_or(false),
                enumerable: descriptor.enumerable.unwrap_or(false),
                configurable: descriptor.configurable.unwrap_or(false),
            });
        }
        let prototype = object
            .internal_get_prototype_of(ctx.vm())
            .map_err(|_| "Cannot inspect prototype")?;
        Ok(ObjectProperties {
            properties,
            prototype: self.describe(
                ctx,
                prototype.map_or(api::Value::NULL, api::Value::from_object),
                paused,
            )?,
        })
    }
}

pub(super) struct Binding {
    pub name: String,
    pub value: RemoteValue,
    pub mutable: bool,
}

pub(super) enum Scope {
    Declarative {
        function_name: Option<String>,
        bindings: Vec<Binding>,
    },
    Object(RemoteValue),
}

pub(super) fn evaluate(
    ctx: Ctx<'_>,
    pause: Option<&DebuggerPauseInfo<'_>>,
    frame: Option<usize>,
    text: &str,
) -> Result<api::Value, api::Throw> {
    let text = crate::values::utf16(text);
    if let (Some(pause), Some(frame)) = (pause, frame) {
        return ctx
            .vm()
            .debugger()
            .expect("inspector enabled")
            .evaluate_in_frame(
                ctx.vm(),
                pause.execution_context(frame),
                Utf16View::of_string(&text),
                UpdateOriginalBindings::Yes,
            );
    }
    let realm = ctx.vm().current_realm().expect("inspector has a realm");
    match api::Script::parse_with_filename(ctx.vm(), &text, realm, "debugger eval code") {
        Ok(script) => ctx.vm().run_script(script, None),
        Err(_) => {
            // Use the same parser through the values API to preserve a JavaScript SyntaxError.
            let error =
                ctx.evaluate_script(&Utf16View::of_string(&text).code_units().collect::<Vec<_>>());
            match error {
                Err(error) => Err(api::Throw::new(error.into_value(ctx).raw())),
                Ok(value) => Ok(value.raw()),
            }
        }
    }
}

pub(super) fn scopes(
    ctx: Ctx<'_>,
    pause: &DebuggerPauseInfo<'_>,
    frame: usize,
    handles: &mut Handles,
) -> Result<Vec<Scope>, String> {
    let checkpoint = handles.checkpoint();
    let result = frame_scopes(ctx, pause, frame, handles);
    if result.is_err() {
        handles.rollback(checkpoint);
    }
    result
}

fn frame_scopes(
    ctx: Ctx<'_>,
    pause: &DebuggerPauseInfo<'_>,
    frame: usize,
    handles: &mut Handles,
) -> Result<Vec<Scope>, String> {
    let context = pause.execution_context(frame);
    let debugger = ctx.vm().debugger().ok_or("Debugger is disabled")?;
    let locals = debugger.bindings_for_frame(ctx.vm(), context);
    let mut scopes = Vec::new();
    let bindings = locals
        .values()
        .iter()
        .map(|binding| {
            Ok(Binding {
                name: Utf16View::of_fly_string(&binding.name).to_utf8(),
                value: handles.describe(ctx, binding.value, true)?,
                mutable: binding.is_mutable,
            })
        })
        .collect::<Result<Vec<_>, String>>()?;
    if !bindings.is_empty() {
        scopes.push(Scope::Declarative {
            function_name: Some(Utf16View::of_fly_string(&context.function_name()).to_utf8()),
            bindings,
        });
    }
    let mut environment = context.lexical_environment.get();
    while let Some(current) = environment {
        let global_record;
        let declaration = if let Some(global) = current.downcast_ref::<GlobalEnvironment>() {
            global_record = global.declarative_record();
            Some(&*global_record)
        } else {
            current.as_declarative_environment()
        };
        if let Some(declaration) = declaration {
            let bindings = declaration
                .bindings()
                .into_iter()
                .map(|name| {
                    let value = declaration
                        .get_binding_value(ctx.vm(), &name, true)
                        .unwrap_or(api::Value::EMPTY);
                    Ok(Binding {
                        name: Utf16View::of_fly_string(&name).to_utf8(),
                        value: handles.describe(ctx, value, true)?,
                        mutable: declaration.binding_is_mutable_by_name(&name),
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            let function_name =
                current
                    .downcast_ref::<api::FunctionEnvironment>()
                    .map(|environment| {
                        Utf16View::of_string(&environment.function_object().name_for_call_stack())
                            .to_utf8()
                    });
            scopes.push(Scope::Declarative {
                function_name,
                bindings,
            });
        }
        let object = if let Some(global) = current.downcast_ref::<GlobalEnvironment>() {
            Some(global.global_this_value())
        } else {
            current
                .downcast_ref::<ObjectEnvironment>()
                .map(|environment| environment.binding_object())
        };
        if let Some(object) = object {
            scopes.push(Scope::Object(handles.describe(
                ctx,
                api::Value::from_object(object),
                true,
            )?));
        }
        environment = Environment::outer_environment(&current);
    }
    Ok(scopes)
}

pub(super) struct Source {
    pub code: Rc<SourceCode>,
    pub identity: String,
    pub url: String,
    pub text: String,
    positions: OnceCell<Vec<(u32, u32)>>,
    entries: OnceCell<Vec<(u32, u32)>>,
    originals: Vec<String>,
}

impl Source {
    pub fn new(ctx: Ctx<'_>, code: Rc<SourceCode>) -> Self {
        let identity = Utf16View::of_string(code.filename()).to_utf8();
        let text = Utf16View::of_string(&code.code()).to_utf8();
        let map = crate::module_loader::source_map::public_map_payload(ctx, &identity)
            .ok()
            .flatten()
            .map(|(json, _)| json);
        let url = if map.is_some() {
            format!(
                "{identity}{}tuki-generated",
                if identity.contains('?') { "&" } else { "?" }
            )
        } else {
            identity.clone()
        };
        let originals = map
            .as_deref()
            .and_then(|json| oxc_sourcemap::SourceMap::from_json_string(json).ok())
            .map(|map| map.get_sources().flatten().map(str::to_owned).collect())
            .unwrap_or_default();
        Self {
            code,
            identity,
            url,
            text,
            positions: OnceCell::new(),
            entries: OnceCell::new(),
            originals,
        }
    }

    fn matches_url(&self, url: &str) -> bool {
        self.url == url || self.identity == url || self.originals.iter().any(|source| source == url)
    }

    pub fn positions(&self) -> &[(u32, u32)] {
        self.positions.get_or_init(|| self.collect_positions(false))
    }

    fn collect_positions(&self, entries: bool) -> Vec<(u32, u32)> {
        let text = self.code.code();
        let collect = if entries {
            api::breakpoint_entry_positions_for_source
        } else {
            api::breakpoint_positions_for_source
        };
        let mut positions = collect(&text, ProgramType::Module, 1);
        if positions.is_empty() {
            positions = collect(&text, ProgramType::Script, 1);
        }
        positions
            .into_iter()
            .map(|position| {
                (
                    position.line,
                    self.utf16_column(position.line, position.column.saturating_sub(1)),
                )
            })
            .collect()
    }

    pub fn resolve_position(
        &self,
        ctx: Ctx<'_>,
        url: &str,
        line: u32,
        column: Option<u32>,
    ) -> Result<(u32, u32), String> {
        let (line, column) = if url != self.url && self.originals.iter().any(|source| source == url)
        {
            let (json, _) =
                crate::module_loader::source_map::public_map_payload(ctx, &self.identity)
                    .map_err(|error| error.to_string())?
                    .ok_or("Source map is unavailable or read permission was denied")?;
            let map = oxc_sourcemap::SourceMap::from_json_string(&json)
                .map_err(|error| error.to_string())?;
            let token = map
                .get_tokens()
                .filter(|token| {
                    token.get_source_id().and_then(|id| map.get_source(id)) == Some(url)
                        && (token.get_src_line() > line - 1
                            || token.get_src_line() == line - 1
                                && token.get_src_col() >= column.unwrap_or(0))
                })
                .min_by_key(|token| {
                    (
                        token.get_src_line(),
                        token.get_src_col(),
                        token.get_dst_line(),
                        token.get_dst_col(),
                    )
                })
                .ok_or("No generated position maps to this original source location")?;
            (token.get_dst_line() + 1, Some(token.get_dst_col()))
        } else {
            (line, column)
        };
        let positions = if column.unwrap_or(0) == 0 {
            self.entries
                .get_or_init(|| self.collect_positions(true))
                .as_slice()
        } else {
            self.positions()
        };
        positions
            .iter()
            .copied()
            .find(|(candidate_line, candidate_column)| {
                *candidate_line > line
                    || *candidate_line == line && *candidate_column >= column.unwrap_or(0)
            })
            .ok_or_else(|| "No breakable position at or after this location".into())
    }

    pub fn utf16_column(&self, line: u32, codepoints: u32) -> u32 {
        self.text
            .lines()
            .nth(line.saturating_sub(1) as usize)
            .unwrap_or("")
            .chars()
            .take(codepoints as usize)
            .map(|ch| ch.len_utf16() as u32)
            .sum()
    }

    pub fn engine_column(&self, line: u32, utf16: u32) -> u32 {
        let mut units = 0;
        let mut points = 1;
        for ch in self
            .text
            .lines()
            .nth(line.saturating_sub(1) as usize)
            .unwrap_or("")
            .chars()
        {
            if units >= utf16 {
                break;
            }
            units += ch.len_utf16() as u32;
            points += 1;
        }
        points
    }
}

pub(super) fn heap_json(ctx: Ctx<'_>, graph: bool) -> Result<Json, String> {
    unsafe extern "C" fn receive(context: *mut std::ffi::c_void, bytes: *const u8, length: usize) {
        // SAFETY: The native bridge lends valid UTF-8 bytes for the call. The output lives
        // on heap_json's stack until the synchronous native call returns.
        let output = unsafe { &mut *context.cast::<Vec<u8>>() };
        output.extend_from_slice(unsafe { std::slice::from_raw_parts(bytes, length) });
    }
    let mut bytes = Vec::<u8>::new();
    // SAFETY: Only the owning VM thread calls this. No borrowed native data escapes receive.
    unsafe {
        let heap = ctx.vm().heap().raw().cast();
        let output = (&raw mut bytes).cast();
        if graph {
            libjs_sys::ffi::tuki_heap_graph(heap, output, receive);
        } else {
            libjs_sys::ffi::tuki_heap_census(heap, output, receive);
        }
    }
    serde_json::from_slice(&bytes).map_err(|error| error.to_string())
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub(super) struct BreakpointLocation {
    pub url: String,
    pub line: u32,
    pub column: Option<u32>,
}

struct BreakpointRegistration {
    ids: HashMap<usize, u32>,
    condition: Option<String>,
}

#[derive(Default)]
pub(super) struct Breakpoints {
    entries: HashMap<BreakpointLocation, BreakpointRegistration>,
}

impl Breakpoints {
    fn install(
        ctx: Ctx<'_>,
        source: &Source,
        location: &BreakpointLocation,
    ) -> Result<u32, String> {
        let (line, column) =
            source.resolve_position(ctx, &location.url, location.line, location.column)?;
        ctx.vm()
            .debugger()
            .ok_or("Debugger is disabled")?
            .add_breakpoint_at_source_position(
                source.code.clone(),
                line,
                source.engine_column(line, column),
            )
            .map_err(str::to_owned)
    }

    pub fn set(
        &mut self,
        ctx: Ctx<'_>,
        sources: &[Source],
        location: BreakpointLocation,
        condition: Option<String>,
    ) -> Result<(), String> {
        if let Some(registration) = self.entries.get_mut(&location) {
            registration.condition = condition;
            return Ok(());
        }
        if self.entries.len() >= 1024 {
            return Err("Breakpoint limit is 1024 per connection".into());
        }
        let mut ids = HashMap::new();
        for (index, source) in sources
            .iter()
            .enumerate()
            .filter(|(_, source)| source.matches_url(&location.url))
        {
            match Self::install(ctx, source, &location) {
                Ok(id) => {
                    ids.insert(index, id);
                }
                Err(error) => {
                    self.remove_ids(ctx, ids.into_values());
                    return Err(error);
                }
            }
        }
        self.entries
            .insert(location, BreakpointRegistration { ids, condition });
        Ok(())
    }

    pub fn remove(&mut self, ctx: Ctx<'_>, location: &BreakpointLocation) {
        if let Some(registration) = self.entries.remove(location) {
            self.remove_ids(ctx, registration.ids.into_values());
        }
    }

    fn remove_ids(&self, ctx: Ctx<'_>, ids: impl Iterator<Item = u32>) {
        if let Some(debugger) = ctx.vm().debugger() {
            for id in ids {
                if !self
                    .entries
                    .values()
                    .any(|registration| registration.ids.values().any(|other| *other == id))
                {
                    debugger.remove_breakpoint(id);
                }
            }
        }
    }

    pub fn refresh(&mut self, ctx: Ctx<'_>, sources: &[Source]) -> Result<(), String> {
        for (location, registration) in &mut self.entries {
            for (index, source) in sources.iter().enumerate() {
                if !registration.ids.contains_key(&index) && source.matches_url(&location.url) {
                    registration
                        .ids
                        .insert(index, Self::install(ctx, source, location)?);
                }
            }
        }
        Ok(())
    }

    pub fn detach(&mut self, ctx: Ctx<'_>) {
        if let Some(debugger) = ctx.vm().debugger() {
            for registration in self.entries.drain().map(|(_, registration)| registration) {
                for id in registration.ids.into_values() {
                    debugger.remove_breakpoint(id);
                }
            }
        }
    }

    pub fn matches(
        &self,
        ctx: Ctx<'_>,
        pause: &DebuggerPauseInfo<'_>,
    ) -> (bool, Option<api::Value>) {
        for registration in self.entries.values() {
            if !registration
                .ids
                .values()
                .any(|id| pause.breakpoint_ids.contains(id))
            {
                continue;
            }
            if let Some(condition) = &registration.condition {
                match evaluate(ctx, Some(pause), Some(0), condition) {
                    Ok(value) if !Value::from_raw(ctx, value).to_boolean() => continue,
                    Err(error) => return (true, Some(error.value())),
                    _ => {}
                }
            }
            return (true, None);
        }
        (false, None)
    }
}

pub(super) fn source_map(ctx: Ctx<'_>, identity: &str) -> Result<Option<String>, String> {
    let Some((encoded, _)) = crate::module_loader::source_map::public_map_payload(ctx, identity)
        .map_err(|error| error.to_string())?
    else {
        return Ok(None);
    };
    let mut map: Json = serde_json::from_str(&encoded).map_err(|error| error.to_string())?;
    let Some(sources) = map["sources"].as_array().cloned() else {
        return Ok(Some(encoded));
    };
    let mut contents = map["sourcesContent"]
        .as_array()
        .cloned()
        .unwrap_or_default();
    contents.resize(sources.len(), Json::Null);
    let permissions = crate::permissions::current(ctx).map_err(|error| error.to_string())?;
    let vfs = crate::vfs::current(ctx).map_err(|error| error.to_string())?;
    let _gate = permissions.is_enabled().then(|| {
        crate::permissions::PATH_GATE
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    });
    for (index, source) in sources.iter().enumerate() {
        if !contents[index].is_null() {
            continue;
        }
        let Some(source) = source.as_str() else {
            continue;
        };
        let Ok(url) = tuki_url_native::Url::parse(source, Some(identity)) else {
            continue;
        };
        let Ok(path) = crate::module_loader::identity::file_path(url.as_str()) else {
            continue;
        };
        let Some(path_text) = path.to_str() else {
            continue;
        };
        let Ok(descriptor) = crate::permissions::PermissionDescriptor::new(
            crate::permissions::PermissionKind::Read,
            path_text,
        ) else {
            continue;
        };
        if permissions.query(&descriptor).granted()
            && let Ok(text) = crate::vfs::read_to_string(vfs.as_deref(), &path)
        {
            contents[index] = Json::String(text);
        }
    }
    map["sourcesContent"] = Json::Array(contents);
    serde_json::to_string(&map)
        .map(Some)
        .map_err(|error| error.to_string())
}
