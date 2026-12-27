use std::{
    io,
    task::{Context, Poll},
};

use tuki_core::{
    FetchRequestBody, op,
    values::{Ctx, Error, NativeObject, Result, Value},
};
use tuki_streams::native::{ByteSource, Bytes, readable_handle};

struct RequestSource(FetchRequestBody);

impl ByteSource for RequestSource {
    fn poll_read(
        &mut self,
        context: &mut Context<'_>,
        _: usize,
    ) -> Poll<io::Result<Option<Bytes>>> {
        let FetchRequestBody::Stream(stream) = &mut self.0 else {
            return Poll::Ready(Err(io::Error::other("Expected a streaming request body")));
        };

        match stream.as_mut().poll_next(context) {
            Poll::Ready(Some(chunk)) => Poll::Ready(chunk.map(|bytes| Some(Bytes::from(bytes)))),
            Poll::Ready(None) => Poll::Ready(Ok(None)),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[op]
pub fn embedded_request_body<'js>(
    ctx: Ctx<'js>,
    body: NativeObject<'js, Option<FetchRequestBody>>,
) -> Result<Value<'js>> {
    let source = body
        .borrow_mut()?
        .take()
        .ok_or_else(|| Error::type_error("Request body was already transferred"))?;

    readable_handle(ctx, RequestSource(source))
}
