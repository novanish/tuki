use std::{fmt, io, pin::Pin};

use futures_core::Stream;

use super::{Tuki, event_loop};
use crate::{
    bytes::Bytes,
    error::TukiError,
    types::Result,
    values::{
        self, FromJs, Function, IntoJs, NativeObject, Object, Persistent, Promise, Uint8Array,
    },
};

/// An embedded Fetch request body. An empty buffered body becomes a null Fetch body.
#[derive(Default)]
pub enum FetchRequestBody {
    /// No Fetch body, including for GET and HEAD requests.
    #[default]
    Empty,
    /// Owned bytes. An empty vector is treated as no Fetch body.
    Buffered(Vec<u8>),
    /// A present body, even if the source yields no chunks. Invalid for GET and HEAD.
    Stream(Pin<Box<dyn Stream<Item = io::Result<Vec<u8>>> + Send>>),
}

impl FetchRequestBody {
    /// Stream owned byte chunks to JavaScript as it reads the request body.
    pub fn stream(source: impl Stream<Item = io::Result<Vec<u8>>> + Send + 'static) -> Self {
        Self::Stream(Box::pin(source))
    }
}

impl From<Vec<u8>> for FetchRequestBody {
    fn from(bytes: Vec<u8>) -> Self {
        Self::Buffered(bytes)
    }
}

/// A response body that drives its owning VM when the host requests a chunk.
///
/// Read to EOF or call `cancel` before reusing the runtime. Dropping the body starts
/// cancellation, which the next dispatch finishes. If a pending read or cancellation
/// future is dropped, discard the runtime, just as for a cancelled dispatch.
pub struct FetchResponseBody<'runtime> {
    runtime: &'runtime mut Tuki,
    bridge: Option<Persistent>,
}

impl fmt::Debug for FetchResponseBody<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("FetchResponseBody")
            .field("finished", &self.bridge.is_none())
            .finish_non_exhaustive()
    }
}

impl FetchResponseBody<'_> {
    /// Read the next owned chunk, or `None` at EOF. Stream failures are Rust errors.
    pub async fn next_chunk(&mut self) -> Result<Option<Vec<u8>>> {
        let Some(bridge) = self.bridge.as_ref() else {
            return Ok(None);
        };

        self.runtime.ensure_usable()?;
        let evaluation = self.runtime.fetch_operation(bridge, "read")?;

        self.runtime
            .event_loop
            .run_embedded(&self.runtime.engine, &evaluation)
            .await?;

        let chunk = self.runtime.engine.with(|ctx| {
            let result = (|| -> values::Result<_> {
                let promise: Promise = evaluation.restore(ctx)?;
                let value = promise.result();

                if value.is_null() {
                    Ok(None)
                } else {
                    Ok(Some(Bytes::from_js(ctx, value)?.0))
                }
            })();
            result.map_err(|error| event_loop::exception(ctx, error))
        })?;

        if chunk.is_none() {
            self.bridge = None;
        }

        Ok(chunk)
    }

    /// Cancel both bodies and wait for the JavaScript source's cancellation hook.
    pub async fn cancel(mut self) -> Result<()> {
        let Some(bridge) = self.bridge.take() else {
            return Ok(());
        };

        let evaluation = self.runtime.fetch_operation(&bridge, "cancel")?;

        self.runtime
            .event_loop
            .run_embedded(&self.runtime.engine, &evaluation)
            .await
    }
}

impl Drop for FetchResponseBody<'_> {
    fn drop(&mut self) {
        if let Some(bridge) = self.bridge.take() {
            // Drop cannot await a user cancellation hook. Preserve its result so the
            // next dispatch observes failures instead of creating an unhandled rejection.
            self.runtime.fetch_cleanup = Some(self.runtime.fetch_operation(&bridge, "cancel"));
        }
    }
}

impl Tuki {
    /// Invoke `default.fetch(request)` and return as soon as response headers are ready.
    ///
    /// Request streams are pulled on demand and may remain active while the response
    /// is read. The response body borrows this runtime, keeping dispatches sequential.
    /// There is no listener, HTTP framing, or implicit 500 response. The host owns
    /// networking, limits and timeouts. If a pending dispatch future is dropped,
    /// discard the runtime.
    pub async fn dispatch_fetch<B: Into<FetchRequestBody>>(
        &mut self,
        request: http::Request<B>,
    ) -> Result<http::Response<FetchResponseBody<'_>>> {
        self.ensure_usable()?;

        if let Some(cleanup) = self.fetch_cleanup.take() {
            self.event_loop
                .run_embedded(&self.engine, &cleanup?)
                .await?;
        }

        let handler = self.fetch_handler.as_ref().ok_or_else(|| {
            TukiError::Exception("Call load_main_module before dispatch_fetch".into())
        })?;
        let (parts, body) = request.into_parts();

        if !matches!(parts.uri.scheme_str(), Some("http" | "https"))
            || parts.uri.authority().is_none()
        {
            return Err(TukiError::Exception(
                "Fetch request requires an absolute HTTP(S) URI".into(),
            ));
        }

        let (names, values): (Vec<_>, Vec<_>) = parts
            .headers
            .iter()
            .map(|(name, value)| {
                (
                    name.as_str().to_owned(),
                    value
                        .as_bytes()
                        .iter()
                        .map(|&byte| char::from(byte))
                        .collect::<String>(),
                )
            })
            .unzip();

        let evaluation = self.engine.with(|ctx| {
            let result = (|| -> values::Result<_> {
                let dispatch: Function = handler.dispatch.restore(ctx)?;
                let body = match body.into() {
                    FetchRequestBody::Empty => ctx.null(),
                    FetchRequestBody::Buffered(bytes) if bytes.is_empty() => ctx.null(),
                    FetchRequestBody::Buffered(bytes) => Uint8Array::new(ctx, &bytes)?.as_value(),
                    stream @ FetchRequestBody::Stream(_) => {
                        NativeObject::new(ctx, Some(stream))?.as_value()
                    }
                };

                let promise = dispatch.call(
                    ctx.undefined(),
                    &[
                        handler.receiver.value(ctx)?,
                        handler.function.value(ctx)?,
                        ctx.string(&parts.uri.to_string()),
                        ctx.string(parts.method.as_str()),
                        names.into_js(ctx)?,
                        values.into_js(ctx)?,
                        body,
                    ],
                )?;
                Ok(Persistent::save(promise))
            })();
            result.map_err(|error| event_loop::exception(ctx, error))
        })?;

        self.event_loop
            .run_embedded(&self.engine, &evaluation)
            .await?;

        let bridge = self.engine.with(|ctx| -> Result<_> {
            let promise: Promise = evaluation.restore(ctx)?;
            Ok(Persistent::save(promise.result()))
        })?;

        // Acquire the cleanup guard before converting metadata, which can fail for
        // Fetch header values that Rust's HTTP types reject.
        let body = FetchResponseBody {
            runtime: self,
            bridge: Some(bridge.clone()),
        };

        let response = body.runtime.engine.with(|ctx| {
            let result = (|| -> values::Result<_> {
                let result: Object = bridge.restore(ctx)?;
                let status: u32 = result.get("status")?;
                let names: Vec<String> = result.get("names")?;
                let values: Vec<String> = result.get("values")?;
                let mut response = http::Response::new(());

                let status = u16::try_from(status)
                    .map_err(|error| values::Error::type_error(error.to_string()))?;
                *response.status_mut() = http::StatusCode::from_u16(status)
                    .map_err(|error| values::Error::type_error(error.to_string()))?;

                for (name, value) in names.into_iter().zip(values) {
                    let name = http::HeaderName::from_bytes(name.as_bytes())
                        .map_err(|error| values::Error::type_error(error.to_string()))?;

                    let bytes = value
                        .chars()
                        .map(|character| u8::try_from(character as u32))
                        .collect::<std::result::Result<Vec<_>, _>>()
                        .map_err(|_| {
                            values::Error::type_error("Invalid fetch response header value")
                        })?;
                    let value = http::HeaderValue::from_bytes(&bytes)
                        .map_err(|error| values::Error::type_error(error.to_string()))?;
                    response.headers_mut().append(name, value);
                }

                Ok(response)
            })();
            result.map_err(|error| event_loop::exception(ctx, error))
        })?;

        Ok(response.map(|()| body))
    }

    fn fetch_operation(&self, bridge: &Persistent, name: &str) -> Result<Persistent> {
        self.engine.with(|ctx| {
            let result = (|| -> values::Result<_> {
                let bridge: Object = bridge.restore(ctx)?;
                let operation: Function = bridge.get(name)?;
                let promise = operation.call(ctx.undefined(), &[])?;
                let promise = Promise::from_js(ctx, promise)?;

                promise.mark_handled();

                Ok(Persistent::save(promise.as_value()))
            })();
            result.map_err(|error| event_loop::exception(ctx, error))
        })
    }
}
