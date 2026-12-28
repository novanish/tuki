//! Optional storage access supplied by an embedder or extension. The provider is
//! a trusted private module, so inspecting storage never calls public globals.

use crate::{
    module_loader::evaluation::{self, SyncLoad},
    state::with_state,
    values::{Ctx, Function},
};
use libjs_sys::libjs_rust::api;
use serde_json::Value;

fn error_message(ctx: Ctx<'_>, error: crate::values::Error) -> String {
    let fallback = error.to_string();
    let crate::values::Error::Exception(exception) = error else {
        return fallback;
    };
    let Ok(value) = exception.value(ctx) else {
        return fallback;
    };
    if let Some(message) = value.as_string() {
        return message;
    }
    if !value.raw().is_object() || value.raw().as_object().is_proxy_object() {
        return fallback;
    }
    // Report a native permission or quota failure without invoking a replaced
    // Error.toString method or a user-defined message getter.
    let key = api::PropertyKey::from_utf8("message");
    match value
        .raw()
        .as_object()
        .internal_get_own_property(ctx.vm(), &key)
    {
        Ok(Some(descriptor)) => descriptor
            .value
            .and_then(|value| crate::values::Value::from_raw(ctx, value).as_string())
            .unwrap_or(fallback),
        _ => fallback,
    }
}

#[derive(Clone, Copy)]
struct Provider {
    module: &'static str,
    export: &'static str,
}

/// Register a private storage provider. It runs on the VM thread, under the
/// runtime's current permissions, and returns JSON containing strings only.
pub fn register_provider(
    ctx: Ctx<'_>,
    module: &'static str,
    export: &'static str,
) -> crate::values::Result<()> {
    with_state(ctx, |state| {
        state.insert(Provider { module, export })?;
        Ok(())
    })
}

pub(super) fn call(
    ctx: Ctx<'_>,
    kind: &str,
    method: &str,
    name: &str,
    value: &str,
) -> Result<Value, String> {
    let provider = with_state(ctx, |state| {
        if state.contains::<Provider>()? {
            Ok(Some(*state.get::<Provider>()?))
        } else {
            Ok(None)
        }
    })
    .map_err(|error| error.to_string())?;
    let Some(provider) = provider else {
        return if method == "list" {
            Ok(serde_json::json!([]))
        } else {
            Err("No storage provider is installed".into())
        };
    };
    let result = (|| {
        let namespace = evaluation::evaluate_sync(ctx, provider.module, SyncLoad::Internal)?;
        let function: Function = namespace.get(provider.export)?;
        function.call(
            ctx.undefined(),
            &[
                ctx.string(kind),
                ctx.string(method),
                ctx.string(name),
                ctx.string(value),
            ],
        )
    })()
    .map_err(|error| error_message(ctx, error))?;
    let text = result
        .as_string()
        .ok_or("Storage provider must return JSON text")?;
    serde_json::from_str(&text)
        .map_err(|error| format!("Invalid storage provider response: {error}"))
}
