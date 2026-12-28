use tuki_core::{
    extension, op,
    permissions::{self, PermissionDescriptor, PermissionKind, PermissionState, PermissionStatus},
    values::{Ctx, Error, Function, IntoJs, Object, Opt, Persistent, Promise, Result, Value},
};

fn sleep_duration(value: Value<'_>) -> Result<std::time::Duration> {
    let milliseconds = value
        .as_number()
        .ok_or_else(|| Error::type_error("Sleep duration must be a number"))?;
    if !milliseconds.is_finite() || !(0.0..=2_147_483_647.0).contains(&milliseconds) {
        return Err(Error::range_error(
            "Sleep duration must be finite and between 0 and 2147483647 milliseconds",
        ));
    }
    Ok(std::time::Duration::from_millis(milliseconds as u64))
}

#[op]
fn sleep_async<'js>(ctx: Ctx<'js>, milliseconds: Value<'js>) -> Result<Promise<'js>> {
    let duration = sleep_duration(milliseconds)?;
    let promise = Promise::new(ctx)?;
    let pending = Persistent::save(promise.as_value());
    let callback = Function::new(ctx, "sleep", 0, move |arguments| {
        let ctx = arguments.ctx();
        let promise: Promise = pending.restore(ctx)?;
        promise.resolve(ctx.undefined())?;
        Ok(ctx.undefined())
    })?;
    tuki_core::scheduling::schedule_timer(
        ctx,
        callback,
        tuki_core::scheduling::TimerKind::Timeout(duration),
    )?;
    Ok(promise)
}

#[op]
fn sleep_sync(milliseconds: Value<'_>) -> Result<()> {
    std::thread::sleep(sleep_duration(milliseconds)?);
    Ok(())
}

fn descriptor(name: &str, resource: Option<&str>) -> Result<PermissionDescriptor> {
    let kind = PermissionKind::from_name(name)
        .ok_or_else(|| Error::type_error(format!("Unknown permission: {name}")))?;
    match resource {
        Some(resource) => PermissionDescriptor::new(kind, resource)
            .map_err(|error| Error::type_error(error.to_string())),
        None => Ok(PermissionDescriptor::category(kind)),
    }
}

fn status(ctx: Ctx<'_>, status: PermissionStatus) -> Result<Object<'_>> {
    let object = Object::new(ctx)?;
    let state = match status.state {
        PermissionState::Granted => "granted",
        PermissionState::Denied => "denied",
        PermissionState::Prompt => "prompt",
    };
    object.define("state", state)?;
    object.define("partial", status.partial)?;
    Ok(object)
}

#[op]
fn permission_resource(name: String, resource: String) -> Result<String> {
    if resource.is_empty() || resource.contains('\0') {
        return Err(Error::type_error("Invalid permission resource"));
    }
    let kind =
        PermissionKind::from_name(&name).ok_or_else(|| Error::type_error("Unknown permission"))?;
    match kind {
        PermissionKind::Read
        | PermissionKind::Write
        | PermissionKind::Ffi
        | PermissionKind::Addons
        | PermissionKind::Run
        | PermissionKind::Import => Ok(std::path::absolute(resource)?
            .to_string_lossy()
            .into_owned()),
        _ => Ok(resource),
    }
}

#[op]
fn query_permission(ctx: Ctx<'_>, name: String, resource: Opt<String>) -> Result<Object<'_>> {
    let descriptor = descriptor(&name, resource.0.as_deref())?;
    status(ctx, permissions::current(ctx)?.query(&descriptor))
}

#[op]
fn request_permission(ctx: Ctx<'_>, name: String, resource: Opt<String>) -> Result<Object<'_>> {
    let descriptor = descriptor(&name, resource.0.as_deref())?;
    status(
        ctx,
        permissions::request(ctx, &descriptor, "Tuki.permissions.request")?,
    )
}

struct OwnedStatus(PermissionStatus);

impl<'js> IntoJs<'js> for OwnedStatus {
    fn into_js(self, ctx: Ctx<'js>) -> Result<Value<'js>> {
        status(ctx, self.0)?.into_js(ctx)
    }
}

#[op]
fn request_permission_async<'js>(
    ctx: Ctx<'js>,
    name: String,
    resource: Opt<String>,
) -> Result<Promise<'js>> {
    let descriptor = descriptor(&name, resource.0.as_deref())?;
    let container = permissions::current(ctx)?;
    let mut origin = permissions::capture_origin(ctx, "Tuki.permissions.request");
    let scope = origin.cancellation.scope();
    origin.cancellation = scope.cancellation();
    tuki_core::ops::spawn(ctx, async move {
        let result = tokio::task::spawn_blocking(move || {
            OwnedStatus(container.request_with_metadata(&descriptor, || origin))
        })
        .await
        .map_err(|error| error.to_string());
        drop(scope);
        result
    })
}

#[op]
fn revoke_permission(ctx: Ctx<'_>, name: String, resource: Opt<String>) -> Result<Object<'_>> {
    let descriptor = descriptor(&name, resource.0.as_deref())?;
    status(ctx, permissions::current(ctx)?.revoke(&descriptor))
}

extension! {
    name = "runtime",
    ops = [sleep_async, sleep_sync, permission_resource, query_permission, request_permission, request_permission_async, revoke_permission],
    modules = {
        tuki {
            Strict "runtime" => ts("mod.ts"),
        }
    },
}
