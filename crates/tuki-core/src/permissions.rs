//! The permission policy belongs to the host, independently of the JavaScript
//! extension set. Native ops can borrow the runtime's container through
//! FromArg, or opt in to generated checks using the op macro.
pub use tuki_permissions::*;

/// Maximum number of source frames retained for a permission decision.
/// Independent of JavaScript's mutable Error.stackTraceLimit.
#[derive(Clone, Copy)]
pub struct PermissionStackTraceLimit(pub usize);

/// Initial JavaScript error stack limit for each realm in a runtime.
#[derive(Clone, Copy)]
pub struct ErrorStackTraceLimit(pub usize);

pub(crate) struct RuntimeIdentity(pub u64);

/// Worker identity supplied by the trusted worker runtime factory.
pub struct WorkerIdentity(pub u32);

impl Default for PermissionStackTraceLimit {
    fn default() -> Self {
        Self(10)
    }
}

use crate::{
    module_loader::source_map,
    state,
    values::{Arguments, Ctx, Error, FromArg, Result},
};

pub fn current(ctx: Ctx<'_>) -> Result<PermissionsContainer> {
    state::with_state(ctx, |state| {
        Ok(state.get::<PermissionsContainer>()?.clone())
    })
}

impl<'js> FromArg<'js> for PermissionsContainer {
    fn from_arg(arguments: &mut Arguments<'js>) -> Result<Self> {
        current(arguments.ctx())
    }
}

pub fn origin(ctx: Ctx<'_>, api: &str) -> (Option<String>, Vec<PermissionFrame>) {
    (
        Some(api.to_owned()),
        source_map::permission_frames(ctx).unwrap_or_default(),
    )
}

pub fn capture_origin(ctx: Ctx<'_>, api: &str) -> PermissionOrigin {
    let (runtime_id, worker_id) = state::with_state(ctx, |state| {
        Ok((
            state
                .get::<RuntimeIdentity>()
                .ok()
                .map(|identity| identity.0),
            state
                .get::<WorkerIdentity>()
                .ok()
                .map(|identity| identity.0),
        ))
    })
    .unwrap_or_default();
    let (api_name, stack) = origin(ctx, api);
    PermissionOrigin {
        cancellation: state::with_state(ctx, |state| {
            Ok(state
                .get::<PromptCancellation>()
                .map(|cancellation| cancellation.clone())
                .unwrap_or_default())
        })
        .unwrap_or_default(),
        api_name,
        stack,
        runtime_id,
        worker_id,
    }
}

pub fn request(
    ctx: Ctx<'_>,
    descriptor: &PermissionDescriptor,
    api: &str,
) -> Result<PermissionStatus> {
    Ok(current(ctx)?.request_with_metadata(descriptor, || capture_origin(ctx, api)))
}

fn denied(ctx: Ctx<'_>, error: PermissionDenied) -> Error {
    let descriptor = &error.0;
    let permission = match descriptor.kind() {
        PermissionKind::Read => "FileSystemRead",
        PermissionKind::Write => "FileSystemWrite",
        PermissionKind::Run => "ChildProcess",
        PermissionKind::Worker => "WorkerThreads",
        PermissionKind::Addons => "Addons",
        PermissionKind::Ffi => "FFI",
        PermissionKind::Net | PermissionKind::NetConnect | PermissionKind::NetListen => "Network",
        PermissionKind::Inspector => "Inspector",
        PermissionKind::Env => "Environment",
        PermissionKind::Sys => "System",
        PermissionKind::Import => "Import",
    };
    let value = Error::message(error.to_string())
        .with_code("ERR_ACCESS_DENIED")
        .into_value(ctx);
    if let Some(object) = value.as_object() {
        let _ = object.define("permission", permission);
        let _ = object.define("resource", descriptor.resource().unwrap_or_default());
    }
    Error::throw(value)
}

pub fn check(ctx: Ctx<'_>, descriptor: &PermissionDescriptor, api: &str) -> Result<()> {
    if request(ctx, descriptor, api)?.granted() {
        Ok(())
    } else {
        Err(denied(ctx, PermissionDenied(descriptor.clone())))
    }
}

pub fn check_category(ctx: Ctx<'_>, kind: PermissionKind, api: &str) -> Result<()> {
    check(ctx, &PermissionDescriptor::category(kind), api)
}

pub fn check_resource(ctx: Ctx<'_>, kind: PermissionKind, resource: &str, api: &str) -> Result<()> {
    check_path(ctx, kind, resource, PathAccess::Follow, api)
}

pub fn check_path(
    ctx: Ctx<'_>,
    kind: PermissionKind,
    resource: &str,
    access: PathAccess,
    api: &str,
) -> Result<()> {
    let permissions = current(ctx)?;
    if permissions.allows_all(kind) {
        return Ok(());
    }
    let descriptor = PermissionDescriptor::new_path(kind, resource, access)
        .map_err(|error| Error::message(error.to_string()).with_code("ERR_ACCESS_DENIED"))?;
    if permissions
        .request_with_metadata(&descriptor, || capture_origin(ctx, api))
        .granted()
    {
        Ok(())
    } else {
        Err(denied(ctx, PermissionDenied(descriptor)))
    }
}

/// A checked path (or an unresolved loader/command name, which needs a whole
/// category). Revalidate it immediately before acquisition, under PATH_GATE.
pub struct PathAuthorization {
    policy: PermissionsContainer,
    descriptor: PermissionDescriptor,
    path: Option<String>,
}

impl PathAuthorization {
    pub fn new(ctx: Ctx<'_>, kind: PermissionKind, path: Option<&str>, api: &str) -> Result<Self> {
        let policy = current(ctx)?;
        let path = path.filter(|_| policy.is_enabled()).map(str::to_owned);
        let descriptor = match &path {
            Some(path) => PermissionDescriptor::new(kind, path)
                .map_err(|e| Error::message(e.to_string()).with_code("ERR_ACCESS_DENIED"))?,
            None => PermissionDescriptor::category(kind),
        };
        check(ctx, &descriptor, api)?;
        Ok(Self {
            policy,
            descriptor,
            path,
        })
    }

    pub fn descriptor(&self) -> &PermissionDescriptor {
        &self.descriptor
    }

    /// Never prompt while holding the path gate. If a prompt or a concurrent
    /// Tuki filesystem operation changes the target or policy, fail closed.
    /// Drop the guard immediately after acquisition, before callbacks or awaits.
    pub fn lock(&self) -> std::io::Result<Option<std::sync::MutexGuard<'static, ()>>> {
        if !self.policy.is_enabled() {
            return Ok(None);
        }
        let gate = PATH_GATE.lock().unwrap_or_else(|e| e.into_inner());
        let current = match &self.path {
            Some(path) => PermissionDescriptor::new(self.descriptor.kind(), path).ok(),
            None => Some(self.descriptor.clone()),
        };
        if current.as_ref() != Some(&self.descriptor)
            || !self.policy.query(&self.descriptor).granted()
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                PermissionDenied(self.descriptor.clone()),
            ));
        }
        Ok(Some(gate))
    }
}

/// Preserve permission error metadata when a queued acquisition fails its
/// second check. Ordinary OS access errors retain their existing error mapping.
pub fn path_denial(ctx: Ctx<'_>, error: &std::io::Error) -> Option<Error> {
    error
        .get_ref()?
        .downcast_ref::<PermissionDenied>()
        .map(|error| denied(ctx, PermissionDenied(error.0.clone())))
}

pub fn check_net(ctx: Ctx<'_>, host: &str, port: u16, api: &str) -> Result<()> {
    check_net_kind(ctx, PermissionKind::Net, host, port, api)
}

pub fn check_net_connect(ctx: Ctx<'_>, host: &str, port: u16, api: &str) -> Result<()> {
    check_net_kind(ctx, PermissionKind::NetConnect, host, port, api)
}

pub fn check_net_listen(ctx: Ctx<'_>, host: &str, port: u16, api: &str) -> Result<()> {
    check_net_kind(ctx, PermissionKind::NetListen, host, port, api)
}

pub fn check_net_kind(
    ctx: Ctx<'_>,
    kind: PermissionKind,
    host: &str,
    port: u16,
    api: &str,
) -> Result<()> {
    if current(ctx)?.allows_all(kind) {
        return Ok(());
    }
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let resource = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    check_resource(ctx, kind, &resource, api)
}

/// Check the actual address selected by native DNS resolution. The original
/// hostname grant authorizes the lookup, but must not override an IP denial.
pub fn check_resolved_net(
    policy: &PermissionsContainer,
    kind: PermissionKind,
    host: &str,
    address: std::net::SocketAddr,
) -> std::io::Result<()> {
    if policy.allows_all(kind) {
        return Ok(());
    }
    let descriptor = PermissionDescriptor::new(kind, &address.to_string())?;
    if policy.explicitly_denies(&descriptor)
        || (kind == PermissionKind::NetListen
            && address.ip().is_unspecified()
            && !host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .parse::<std::net::IpAddr>()
                .is_ok_and(|ip| ip.is_unspecified()))
    {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            PermissionDenied(descriptor),
        ));
    }
    Ok(())
}
