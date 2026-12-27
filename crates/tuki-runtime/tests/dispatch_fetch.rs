#![cfg(feature = "standard")]

mod support;
use std::{
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};

use futures_core::Stream;
use support::Fixture;
use tokio::{sync::mpsc, time::timeout};
use tuki_runtime::{
    FetchRequestBody, FetchResponseBody,
    http::{Request, Response, StatusCode},
};

struct RequestStream {
    receiver: mpsc::Receiver<io::Result<Vec<u8>>>,
    polls: Arc<AtomicUsize>,
    dropped: Arc<AtomicBool>,
}

impl Stream for RequestStream {
    type Item = io::Result<Vec<u8>>;

    fn poll_next(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        self.polls.fetch_add(1, Ordering::SeqCst);
        self.receiver.poll_recv(context)
    }
}

impl Drop for RequestStream {
    fn drop(&mut self) {
        self.dropped.store(true, Ordering::SeqCst);
    }
}

fn request_stream() -> (mpsc::Sender<io::Result<Vec<u8>>>, RequestStream) {
    let (sender, receiver) = mpsc::channel(1);
    let source = RequestStream {
        receiver,
        polls: Arc::new(AtomicUsize::new(0)),
        dropped: Arc::new(AtomicBool::new(false)),
    };
    (sender, source)
}

fn request(path: &str) -> Request<Vec<u8>> {
    Request::builder()
        .uri(format!("https://example.test{path}"))
        .body(Vec::new())
        .unwrap()
}

async fn collect_response(response: Response<FetchResponseBody<'_>>) -> Response<Vec<u8>> {
    let (parts, mut body) = response.into_parts();
    let mut bytes = Vec::new();

    while let Some(chunk) = body.next_chunk().await.unwrap() {
        bytes.extend_from_slice(&chunk);
    }

    Response::from_parts(parts, bytes)
}

#[tokio::test]
async fn embedded_fetch_reuses_module_and_awaits_async_work() {
    let fixture = Fixture::new();
    let entry = fixture.write("worker.mjs", r#"
        let count = await Promise.resolve(0);
        process.on('exit', () => { throw new Error('unexpected exit'); });
        export default {
            prefix: 'worker',
            async fetch(req) {
                await new Promise(resolve => setTimeout(resolve, 1).unref());
                count++;
                return new Response(this.prefix + ':' + count + ':' + req.method + ':' +
                    new URL(req.url).pathname + ':' + req.headers.get('x-test') + ':' + await req.text(),
                    { status: 201, headers: [['set-cookie', 'a=1'], ['set-cookie', 'b=2']] });
            },
        };
    "#);
    let mut runtime = tuki_runtime::builder().build().unwrap();
    runtime
        .load_main_module(entry.to_str().unwrap())
        .await
        .unwrap();
    for count in 1..=2 {
        let req = Request::builder()
            .method("POST")
            .uri("https://example.test/hello")
            .header("x-test", "yes")
            .body(b"hello".to_vec())
            .unwrap();
        let res = collect_response(runtime.dispatch_fetch(req).await.unwrap()).await;
        assert_eq!(res.status(), StatusCode::CREATED);
        assert_eq!(res.headers().get_all("set-cookie").iter().count(), 2);
        assert_eq!(
            res.body(),
            format!("worker:{count}:POST:/hello:yes:hello").as_bytes()
        );
        runtime.run_gc();
    }
}

#[tokio::test]
async fn embedded_fetch_streams_errors_and_recovers() {
    let fixture = Fixture::new();
    let entry = fixture.write(
        "worker.mjs",
        r#"
        export default {
            fetch(req) {
                const path = new URL(req.url).pathname;
                if (path === '/throw') throw new Error('handler failed');
                if (path === '/reject') return Promise.reject(new Error('rejected handler'));
                if (path === '/invalid') return 42;
                if (path === '/empty') return new Response(null, { status: 204 });
                if (path === '/used') {
                    const response = new Response('used');
                    response.text();
                    return response;
                }
                return new Response(new ReadableStream({
                    async start(controller) {
                        await new Promise(resolve => setTimeout(resolve, 1));
                        controller.enqueue(new Uint8Array([0, 255, 65]));
                        controller.close();
                    },
                }));
            },
        };
    "#,
    );
    let mut runtime = tuki_runtime::builder().build().unwrap();
    let req = || {
        Request::builder()
            .uri("https://example.test/")
            .body(Vec::<u8>::new())
            .unwrap()
    };
    assert!(runtime.dispatch_fetch(req()).await.is_err());
    runtime
        .load_main_module(entry.to_str().unwrap())
        .await
        .unwrap();
    for (path, message) in [
        ("/throw", "handler failed"),
        ("/reject", "rejected handler"),
        ("/invalid", ""),
        ("/used", ""),
    ] {
        let req = Request::builder()
            .uri(format!("https://example.test{path}"))
            .body(Vec::<u8>::new())
            .unwrap();
        let error = runtime.dispatch_fetch(req).await.unwrap_err();
        assert!(error.to_string().contains(message), "{error}");
    }
    let response = collect_response(runtime.dispatch_fetch(req()).await.unwrap()).await;
    assert_eq!(response.body(), &[0, 255, 65]);
    let empty = Request::builder()
        .uri("https://example.test/empty")
        .body(Vec::<u8>::new())
        .unwrap();
    let response = collect_response(runtime.dispatch_fetch(empty).await.unwrap()).await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    assert!(response.body().is_empty());
}

#[tokio::test]
async fn embedded_fetch_rejects_missing_handler() {
    let fixture = Fixture::new();
    let entry = fixture.write("worker.mjs", "export default {};");
    let mut runtime = tuki_runtime::builder().build().unwrap();
    assert!(
        runtime
            .load_main_module(entry.to_str().unwrap())
            .await
            .is_err()
    );
}

#[tokio::test]
async fn embedded_fetch_streams_both_bodies_before_request_eof() {
    let fixture = Fixture::new();
    let entry = fixture.write(
        "worker.mjs",
        r#"
        export default {
            fetch(request) {
                return new Response(request.body, {
                    status: 202,
                    headers: [['set-cookie', 'a=1'], ['set-cookie', 'b=2']],
                });
            },
        };
    "#,
    );
    let mut runtime = tuki_runtime::builder().build().unwrap();
    runtime
        .load_main_module(entry.to_str().unwrap())
        .await
        .unwrap();
    let (sender, source) = request_stream();
    let polls = source.polls.clone();
    let dropped = source.dropped.clone();
    let request = Request::builder()
        .method("POST")
        .uri("https://example.test/echo")
        .body(FetchRequestBody::stream(source))
        .unwrap();

    let response = timeout(Duration::from_secs(5), runtime.dispatch_fetch(request))
        .await
        .unwrap()
        .unwrap();

    assert_eq!(response.status(), StatusCode::ACCEPTED);
    assert_eq!(response.headers().get_all("set-cookie").iter().count(), 2);
    assert_eq!(polls.load(Ordering::SeqCst), 0);
    let mut body = response.into_body();
    sender.send(Ok(vec![0, 255, 65])).await.unwrap();
    assert_eq!(body.next_chunk().await.unwrap(), Some(vec![0, 255, 65]));
    assert!(!dropped.load(Ordering::SeqCst));

    // The second read must wait for the producer while JavaScript continues to run.
    let (chunk, ()) = tokio::join!(body.next_chunk(), async {
        tokio::task::yield_now().await;
        sender.send(Ok(vec![66, 67])).await.unwrap();
    },);
    assert_eq!(chunk.unwrap(), Some(vec![66, 67]));
    drop(sender);
    assert_eq!(body.next_chunk().await.unwrap(), None);
    assert_eq!(body.next_chunk().await.unwrap(), None);
    assert!(dropped.load(Ordering::SeqCst));
}

#[tokio::test]
async fn embedded_fetch_awaits_streaming_request_and_reports_source_errors() {
    let fixture = Fixture::new();
    let entry = fixture.write(
        "worker.mjs",
        r#"
        export default {
            async fetch(request) {
                return new Response(await request.bytes());
            },
        };
    "#,
    );
    let mut runtime = tuki_runtime::builder().build().unwrap();
    runtime
        .load_main_module(entry.to_str().unwrap())
        .await
        .unwrap();

    for fail in [false, true] {
        let (sender, source) = request_stream();
        let dropped = source.dropped.clone();
        let request = Request::builder()
            .method("POST")
            .uri("https://example.test/")
            .body(FetchRequestBody::stream(source))
            .unwrap();
        let producer = async move {
            sender.send(Ok(Vec::new())).await.unwrap();
            sender.send(Ok(vec![0, 255])).await.unwrap();
            if fail {
                sender
                    .send(Err(io::Error::other("upload failed")))
                    .await
                    .unwrap();
            } else {
                sender.send(Ok(vec![65])).await.unwrap();
            }
        };

        let (result, ()) = tokio::join!(runtime.dispatch_fetch(request), producer);

        if fail {
            let error = result.unwrap_err();
            assert!(error.to_string().contains("upload failed"), "{error}");
        } else {
            let mut body = result.unwrap().into_body();
            assert_eq!(body.next_chunk().await.unwrap(), Some(vec![0, 255, 65]));
            assert_eq!(body.next_chunk().await.unwrap(), None);
        }
        assert!(dropped.load(Ordering::SeqCst));
    }
}

#[tokio::test]
async fn embedded_fetch_response_applies_backpressure_and_awaits_cancellation() {
    let fixture = Fixture::new();
    let entry = fixture.write(
        "worker.mjs",
        r#"
        let pulls = 0;
        let cancelled = false;
        export default {
            fetch(request) {
                if (new URL(request.url).pathname === '/stats') {
                    return new Response(`${pulls}:${cancelled}`);
                }
                return new Response(new ReadableStream({
                    async pull(controller) {
                        await new Promise(resolve => setTimeout(resolve, 1).unref());
                        controller.enqueue(new Uint8Array([++pulls]));
                    },
                    async cancel() {
                        await new Promise(resolve => setTimeout(resolve, 1).unref());
                        cancelled = true;
                    },
                }, { highWaterMark: 0 }));
            },
        };
    "#,
    );
    let mut runtime = tuki_runtime::builder().build().unwrap();
    runtime
        .load_main_module(entry.to_str().unwrap())
        .await
        .unwrap();

    let response = runtime.dispatch_fetch(request("/")).await.unwrap();
    let mut body = response.into_body();
    assert_eq!(body.next_chunk().await.unwrap(), Some(vec![1]));
    assert_eq!(body.next_chunk().await.unwrap(), Some(vec![2]));
    body.cancel().await.unwrap();

    let stats = collect_response(runtime.dispatch_fetch(request("/stats")).await.unwrap()).await;
    assert_eq!(stats.body(), b"2:true");
}

#[tokio::test]
async fn embedded_fetch_dropping_response_finishes_cleanup_before_next_dispatch() {
    let fixture = Fixture::new();
    let entry = fixture.write(
        "worker.mjs",
        r#"
        let cancelled = false;
        export default {
            fetch(request) {
                if (new URL(request.url).pathname === '/stats') {
                    return new Response(String(cancelled));
                }
                return new Response(new ReadableStream({
                    async cancel() {
                        await new Promise(resolve => setTimeout(resolve, 1));
                        cancelled = true;
                    },
                }, { highWaterMark: 0 }));
            },
        };
    "#,
    );
    let mut runtime = tuki_runtime::builder().build().unwrap();
    runtime
        .load_main_module(entry.to_str().unwrap())
        .await
        .unwrap();
    let (sender, source) = request_stream();
    let dropped = source.dropped.clone();
    let upload = Request::builder()
        .method("POST")
        .uri("https://example.test/")
        .body(FetchRequestBody::stream(source))
        .unwrap();

    let response = runtime.dispatch_fetch(upload).await.unwrap();
    assert!(!dropped.load(Ordering::SeqCst));
    drop(response);

    assert!(dropped.load(Ordering::SeqCst));
    assert!(sender.is_closed());
    runtime.run_gc();
    let stats = collect_response(runtime.dispatch_fetch(request("/stats")).await.unwrap()).await;
    assert_eq!(stats.body(), b"true");
}

#[tokio::test]
async fn embedded_fetch_reports_response_errors_after_headers_and_recovers() {
    let fixture = Fixture::new();
    let entry = fixture.write(
        "worker.mjs",
        r#"
        export default {
            fetch(request) {
                const path = new URL(request.url).pathname;
                if (path === '/ok') return new Response('ok');
                let reads = 0;
                return new Response(new ReadableStream({
                    pull(controller) {
                        if (reads++ === 0) {
                            controller.enqueue(new Uint8Array([65]));
                        } else if (path === '/invalid') {
                            controller.enqueue('invalid');
                        } else {
                            controller.error(new Error('response failed'));
                        }
                    },
                }, { highWaterMark: 0 }));
            },
        };
    "#,
    );
    let mut runtime = tuki_runtime::builder().build().unwrap();
    runtime
        .load_main_module(entry.to_str().unwrap())
        .await
        .unwrap();

    for (path, message) in [("/error", "response failed"), ("/invalid", "Uint8Array")] {
        let response = runtime.dispatch_fetch(request(path)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let mut body = response.into_body();
        assert_eq!(body.next_chunk().await.unwrap(), Some(vec![65]));
        let error = body.next_chunk().await.unwrap_err();
        assert!(error.to_string().contains(message), "{error}");
        drop(body);

        let response =
            collect_response(runtime.dispatch_fetch(request("/ok")).await.unwrap()).await;
        assert_eq!(response.body(), b"ok");
    }
}

#[tokio::test]
async fn embedded_fetch_cancels_upload_on_invalid_request_or_handler_failure() {
    let fixture = Fixture::new();
    let entry = fixture.write(
        "worker.mjs",
        r#"
        export default {
            fetch() {
                throw new Error('handler failed');
            },
        };
    "#,
    );
    let mut runtime = tuki_runtime::builder().build().unwrap();
    runtime
        .load_main_module(entry.to_str().unwrap())
        .await
        .unwrap();

    for method in ["GET", "POST"] {
        let (sender, source) = request_stream();
        let dropped = source.dropped.clone();
        let request = Request::builder()
            .method(method)
            .uri("https://example.test/")
            .body(FetchRequestBody::stream(source))
            .unwrap();

        assert!(runtime.dispatch_fetch(request).await.is_err());

        assert!(dropped.load(Ordering::SeqCst));
        assert!(sender.is_closed());
    }
}

#[tokio::test]
async fn embedded_fetch_reports_cancellation_failures() {
    let fixture = Fixture::new();
    let entry = fixture.write(
        "worker.mjs",
        r#"
        export default {
            fetch(request) {
                if (new URL(request.url).pathname === '/ok') {
                    return new Response('ok');
                }

                return new Response(new ReadableStream({
                    async cancel() {
                        await new Promise(resolve => setTimeout(resolve, 1));
                        throw new Error('cancel failed');
                    },
                }, { highWaterMark: 0 }));
            },
        };
    "#,
    );
    let mut runtime = tuki_runtime::builder().build().unwrap();
    runtime
        .load_main_module(entry.to_str().unwrap())
        .await
        .unwrap();

    let body = runtime
        .dispatch_fetch(request("/"))
        .await
        .unwrap()
        .into_body();
    let error = body.cancel().await.unwrap_err();
    assert!(error.to_string().contains("cancel failed"), "{error}");
    assert_eq!(
        collect_response(runtime.dispatch_fetch(request("/ok")).await.unwrap())
            .await
            .body(),
        b"ok"
    );

    drop(runtime.dispatch_fetch(request("/")).await.unwrap());
    let error = runtime.dispatch_fetch(request("/ok")).await.unwrap_err();
    assert!(error.to_string().contains("cancel failed"), "{error}");
    assert_eq!(
        collect_response(runtime.dispatch_fetch(request("/ok")).await.unwrap())
            .await
            .body(),
        b"ok"
    );
}

#[tokio::test]
async fn embedded_fetch_cleans_up_when_response_headers_are_invalid_for_rust() {
    let fixture = Fixture::new();
    let entry = fixture.write(
        "worker.mjs",
        r#"
        let cancelled = false;
        export default {
            fetch(request) {
                if (new URL(request.url).pathname === '/stats') {
                    return new Response(String(cancelled));
                }

                return new Response(new ReadableStream({
                    cancel() {
                        cancelled = true;
                    },
                }), { headers: { 'x-invalid': '\x01' } });
            },
        };
    "#,
    );
    let mut runtime = tuki_runtime::builder().build().unwrap();
    runtime
        .load_main_module(entry.to_str().unwrap())
        .await
        .unwrap();
    let (sender, source) = request_stream();
    let dropped = source.dropped.clone();
    let upload = Request::builder()
        .method("POST")
        .uri("https://example.test/")
        .body(FetchRequestBody::stream(source))
        .unwrap();

    assert!(runtime.dispatch_fetch(upload).await.is_err());

    assert!(dropped.load(Ordering::SeqCst));
    assert!(sender.is_closed());
    assert_eq!(
        collect_response(runtime.dispatch_fetch(request("/stats")).await.unwrap())
            .await
            .body(),
        b"true"
    );
}

#[tokio::test]
async fn embedded_fetch_streaming_ignores_replaced_public_prototypes() {
    let fixture = Fixture::new();
    let entry = fixture.write(
        "worker.mjs",
        r#"
        function poisoned() {
            throw new Error('replaced prototype was called');
        }

        ReadableStream.prototype.getReader = poisoned;
        ReadableStreamDefaultReader.prototype.read = poisoned;
        ReadableStreamDefaultReader.prototype.cancel = poisoned;
        ReadableStreamDefaultReader.prototype.releaseLock = poisoned;
        Response.prototype.bytes = poisoned;
        Object.defineProperty(Response.prototype, 'headers', { get: poisoned });
        Object.defineProperty(Response.prototype, 'body', { get: poisoned });
        Object.defineProperty(Response.prototype, 'status', { get: poisoned });

        export default {
            fetch(request) {
                return new Response(request.body);
            },
        };
    "#,
    );
    let mut runtime = tuki_runtime::builder().build().unwrap();
    runtime
        .load_main_module(entry.to_str().unwrap())
        .await
        .unwrap();
    let (sender, source) = request_stream();
    sender.send(Ok(vec![0, 255])).await.unwrap();
    drop(sender);
    let request = Request::builder()
        .method("POST")
        .uri("https://example.test/")
        .body(FetchRequestBody::stream(source))
        .unwrap();

    let mut body = runtime.dispatch_fetch(request).await.unwrap().into_body();

    assert_eq!(body.next_chunk().await.unwrap(), Some(vec![0, 255]));
    assert_eq!(body.next_chunk().await.unwrap(), None);
}

#[tokio::test]
async fn embedded_fetch_response_read_reports_runtime_exit() {
    let fixture = Fixture::new();
    let entry = fixture.write(
        "worker.mjs",
        r#"
        export default {
            fetch() {
                return new Response(new ReadableStream({
                    pull() {
                        process.exit(23);
                    },
                }, { highWaterMark: 0 }));
            },
        };
    "#,
    );
    let mut runtime = tuki_runtime::builder().build().unwrap();
    runtime
        .load_main_module(entry.to_str().unwrap())
        .await
        .unwrap();
    let mut body = runtime
        .dispatch_fetch(request("/"))
        .await
        .unwrap()
        .into_body();

    let error = body.next_chunk().await.unwrap_err();

    assert!(matches!(error, tuki_runtime::error::TukiError::Exit(23)));
}

#[tokio::test]
async fn embedded_fetch_cancelled_read_releases_upload_when_runtime_is_dropped() {
    let fixture = Fixture::new();
    let entry = fixture.write(
        "worker.mjs",
        r#"
        export default {
            fetch(request) {
                return new Response(request.body);
            },
        };
    "#,
    );
    let mut runtime = tuki_runtime::builder().build().unwrap();
    runtime
        .load_main_module(entry.to_str().unwrap())
        .await
        .unwrap();
    let (sender, source) = request_stream();
    let dropped = source.dropped.clone();
    let upload = Request::builder()
        .method("POST")
        .uri("https://example.test/")
        .body(FetchRequestBody::stream(source))
        .unwrap();
    let mut body = runtime.dispatch_fetch(upload).await.unwrap().into_body();

    assert!(
        timeout(Duration::from_millis(20), body.next_chunk())
            .await
            .is_err()
    );
    drop(body);
    drop(runtime);

    assert!(sender.is_closed());
    assert!(dropped.load(Ordering::SeqCst));
}
