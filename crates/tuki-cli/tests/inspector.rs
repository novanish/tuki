use std::{
    collections::VecDeque,
    io::{BufRead, BufReader, Read, Write},
    net::{SocketAddr, TcpStream},
    process::{Child, Command, Stdio},
    sync::mpsc,
    time::{Duration, Instant},
};

use serde_json::{Value, json};

struct Runtime {
    child: Child,
    _directory: tempfile::TempDir,
    address: SocketAddr,
}

impl Runtime {
    fn start(source: &str, extension: &str) -> Self {
        Self::fixture(source, extension, &[], &[])
    }

    fn fixture(source: &str, extension: &str, files: &[(&str, &str)], arguments: &[&str]) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let file = directory.path().join(format!("main.{extension}"));
        std::fs::write(&file, source).unwrap();
        for (name, content) in files {
            std::fs::write(directory.path().join(name), content).unwrap();
        }
        let mut child = Command::new(env!("CARGO_BIN_EXE_tuki"))
            .args(["--no-config", "--inspect-brk=127.0.0.1:0"])
            .args(arguments)
            .arg(file)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = child.stderr.take().unwrap();
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let mut stderr = BufReader::new(stderr);
            let mut line = String::new();
            let result = loop {
                line.clear();
                match stderr.read_line(&mut line) {
                    Ok(0) => {
                        break Err(std::io::Error::new(
                            std::io::ErrorKind::UnexpectedEof,
                            "Inspector did not start",
                        ));
                    }
                    Ok(_) if line.starts_with("Debugger listening on rdp://") => break Ok(line),
                    Ok(_) => eprint!("{line}"),
                    Err(error) => break Err(error),
                }
            };
            let _ = sender.send(result);
            let mut rest = String::new();
            let _ = stderr.read_to_string(&mut rest);
            if !rest.trim().is_empty() {
                eprintln!("{rest}");
            }
        });
        let line = receiver
            .recv_timeout(Duration::from_secs(10))
            .unwrap()
            .unwrap();
        let address = line
            .trim()
            .strip_prefix("Debugger listening on rdp://")
            .unwrap_or_else(|| panic!("Inspector did not start: {line}"))
            .parse()
            .unwrap();
        Self {
            child,
            _directory: directory,
            address,
        }
    }

    fn connect(&self) -> Client {
        Client::connect(self.address)
    }

    fn finish(&mut self) -> String {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                let mut output = String::new();
                self.child
                    .stdout
                    .as_mut()
                    .unwrap()
                    .read_to_string(&mut output)
                    .unwrap();
                assert!(status.success(), "Runtime failed: {status}; {output}");
                return output;
            }
            assert!(Instant::now() < deadline, "Runtime stayed suspended");
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Runtime {
    fn drop(&mut self) {
        if self.child.try_wait().ok().flatten().is_none() {
            let _ = self.child.kill();
        }
        let _ = self.child.wait();
    }
}

struct Client {
    stream: TcpStream,
    queued: VecDeque<Value>,
}

impl Client {
    fn connect(address: SocketAddr) -> Self {
        let stream = TcpStream::connect(address).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        stream
            .set_write_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut client = Self {
            stream,
            queued: VecDeque::new(),
        };
        assert_eq!(client.read()["from"], "root");
        client
    }

    fn read(&mut self) -> Value {
        let mut length = String::new();
        loop {
            let mut byte = [0];
            self.stream.read_exact(&mut byte).unwrap();
            if byte[0] == b':' {
                break;
            }
            length.push(char::from(byte[0]));
        }
        let length: usize = length.parse().unwrap();
        assert!(length < 64 * 1024 * 1024);
        let mut bytes = vec![0; length];
        self.stream.read_exact(&mut bytes).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn send(&mut self, packet: Value) {
        let bytes = serde_json::to_vec(&packet).unwrap();
        write!(self.stream, "{}:", bytes.len()).unwrap();
        self.stream.write_all(&bytes).unwrap();
    }

    fn heap_snapshot(&mut self, snapshot: &str) -> Vec<u8> {
        self.send(json!({
            "to": "heapSnapshotFile", "type": "transferHeapSnapshot", "snapshotId": snapshot,
        }));
        loop {
            let mut header = Vec::new();
            loop {
                let mut byte = [0];
                self.stream.read_exact(&mut byte).unwrap();
                if byte[0] == b':' {
                    break;
                }
                header.push(byte[0]);
            }
            let header = String::from_utf8(header).unwrap();
            if let Some(bulk) = header.strip_prefix("bulk ") {
                let parts: Vec<_> = bulk.split(' ').collect();
                assert_eq!(parts[0], "heapSnapshotFile");
                let size = parts[2].parse::<usize>().unwrap();
                assert!(size <= 32 * 1024 * 1024);
                let mut bytes = vec![0; size];
                self.stream.read_exact(&mut bytes).unwrap();
                return bytes;
            }
            let mut body = vec![0; header.parse::<usize>().unwrap()];
            self.stream.read_exact(&mut body).unwrap();
            let packet: Value = serde_json::from_slice(&body).unwrap();
            assert!(packet.get("error").is_none(), "{packet}");
            self.queued.push_back(packet);
        }
    }

    fn request(&mut self, actor: &str, method: &str, mut fields: Value) -> Value {
        fields["to"] = json!(actor);
        fields["type"] = json!(method);
        self.send(fields);
        loop {
            let response = self.read();
            let event = response["type"].as_str().is_some_and(|kind| {
                [
                    "paused",
                    "resumed",
                    "evaluationResult",
                    "consoleAPICall",
                    "storesUpdate",
                    "storesCleared",
                    "resources-available-array",
                    "target-available-form",
                ]
                .contains(&kind)
            });
            if response["from"] == actor && !event {
                return response;
            }
            self.queued.push_back(response);
        }
    }

    fn ok(&mut self, actor: &str, method: &str, fields: Value) -> Value {
        let response = self.request(actor, method, fields);
        assert!(
            response.get("error").is_none(),
            "{actor}.{method}: {response}"
        );
        response
    }

    fn event(&mut self, kind: &str) -> Value {
        if let Some(index) = self.queued.iter().position(|packet| packet["type"] == kind) {
            return self.queued.remove(index).unwrap();
        }
        loop {
            let packet = self.read();
            if packet["type"] == kind {
                return packet;
            }
            self.queued.push_back(packet);
        }
    }

    fn attach(&mut self) -> Value {
        assert_eq!(
            self.ok("root", "listTabs", json!({}))["tabs"][0]["actor"],
            "tab"
        );
        self.ok("thread", "attach", json!({}));
        self.event("paused")
    }

    fn evaluate(&mut self, text: &str, frame: Option<&str>) -> Value {
        self.ok(
            "console",
            "evaluateJSAsync",
            json!({"text":text,"frameActor":frame}),
        );
        let result = self.event("evaluationResult");
        assert_eq!(result["hasException"], false, "{result}");
        result["result"].clone()
    }
}

#[test]
fn entry_pause_frames_scopes_objects_and_evaluation() {
    let mut runtime = Runtime::start("globalThis.marker = 42;\nconsole.log('complete');\n", "mjs");
    let mut client = runtime.connect();
    let paused = client.attach();
    assert_eq!(paused["why"]["type"], "interrupted");
    assert_eq!(
        client.evaluate("globalThis.marker", None),
        json!({"type":"undefined"})
    );
    let frame = paused["frame"]["actor"].as_str().unwrap();
    let environment = client.ok(frame, "getEnvironment", json!({}));
    assert!(environment["environment"].is_object());
    let object = client.evaluate(
        "({ answer: 42, get unsafe() { throw new Error('getter ran'); } })",
        Some(frame),
    );
    let actor = object["actor"].as_str().unwrap();
    let properties = client.ok(actor, "prototypeAndProperties", json!({}));
    assert_eq!(properties["ownProperties"]["answer"]["value"], 42.0);
    assert!(properties["ownProperties"]["unsafe"]["get"].is_object());
    client.ok("memory", "forceGarbageCollection", json!({}));
    assert_eq!(
        client.ok(actor, "prototypeAndProperties", json!({}))["ownProperties"]["answer"]["value"],
        42.0
    );
    client.ok("thread", "resume", json!({}));
    assert!(runtime.finish().contains("complete"));
}

#[test]
fn firefox_object_expansion_uses_native_slots_and_preserves_console_iterators() {
    let mut runtime = Runtime::start(
        "const ready = true;\ndebugger;\nconsole.log('complete');\n",
        "mjs",
    );
    let mut client = runtime.connect();
    let paused = client.attach();
    let frame = paused["frame"]["actor"].as_str().unwrap();

    let object = client.evaluate("({ answer: 42, [Symbol('secret')]: 7 })", None);
    let actor = object["actor"].as_str().unwrap();
    assert_eq!(
        client.ok(actor, "property", json!({"name":"answer"}))["descriptor"]["value"],
        42.0
    );
    assert_eq!(
        client.ok(actor, "prototype", json!({}))["prototype"]["type"],
        "object"
    );
    let iterator = client.ok(actor, "enumSymbols", json!({}))["iterator"].clone();
    assert_eq!(iterator["count"], 1);
    let iterator_actor = iterator["actor"].as_str().unwrap();
    let symbols = client.ok(iterator_actor, "all", json!({}));
    assert_eq!(symbols["ownSymbols"][0]["descriptor"]["value"], 7.0);
    assert!(
        symbols["ownSymbols"][0]["name"]
            .as_str()
            .unwrap()
            .contains("secret")
    );

    let map = client.evaluate("new Map([[{ id: 1 }, { value: 2 }]])", Some(frame));
    assert_eq!(map["preview"]["size"], 1);
    let entries = client.ok(map["actor"].as_str().unwrap(), "enumEntries", json!({}));
    let entries = client.ok(
        entries["iterator"]["actor"].as_str().unwrap(),
        "all",
        json!({}),
    );
    assert_eq!(entries["ownProperties"]["0"]["value"]["type"], "mapEntry");
    let set = client.evaluate("new Set([1, 2])", Some(frame));
    assert_eq!(set["preview"]["items"], json!([1.0, 2.0]));
    let entries = client.ok(set["actor"].as_str().unwrap(), "enumEntries", json!({}));
    let entries = client.ok(
        entries["iterator"]["actor"].as_str().unwrap(),
        "all",
        json!({}),
    );
    assert_eq!(entries["ownProperties"]["1"]["value"], 2.0);

    let promise = client.evaluate("Promise.resolve(19)", Some(frame));
    let state = client.ok(
        promise["actor"].as_str().unwrap(),
        "promiseState",
        json!({}),
    );
    assert_eq!(
        state["promiseState"],
        json!({"state":"fulfilled","value":19.0})
    );
    let proxy = client.evaluate(
        "new Proxy({ actual: 23 }, { get() { throw new Error('trap ran'); } })",
        Some(frame),
    );
    assert_eq!(proxy["class"], "Proxy");
    let slots = client.ok(proxy["actor"].as_str().unwrap(), "proxySlots", json!({}));
    let target = client.ok(
        slots["proxyTarget"]["actor"].as_str().unwrap(),
        "prototypeAndProperties",
        json!({}),
    );
    assert_eq!(target["ownProperties"]["actual"]["value"], 23.0);

    client.ok("thread", "resume", json!({}));
    client.event("paused");
    assert_eq!(client.ok(iterator_actor, "all", json!({})), symbols);
    client.ok(iterator_actor, "release", json!({}));
    client.ok("thread", "resume", json!({}));
    assert!(runtime.finish().contains("complete"));
}

#[test]
fn source_position_queries_exclude_the_end_location() {
    let mut runtime = Runtime::start(
        "const first = 1;\nconst second = 2;\nconsole.log(first + second);\n",
        "mjs",
    );
    let mut client = runtime.connect();
    let paused = client.attach();
    let source = paused["frame"]["where"]["actor"].as_str().unwrap();
    let positions = client.ok(
        source,
        "getBreakpointPositionsCompressed",
        json!({
            "query":{"start":{"line":2,"column":0},"end":{"line":3,"column":0}}
        }),
    );
    assert_eq!(positions["positions"].as_object().unwrap().len(), 1);
    assert!(!positions["positions"]["2"].as_array().unwrap().is_empty());
    client.ok("thread", "resume", json!({}));
    assert!(runtime.finish().contains('3'));
}

#[test]
fn conditional_breakpoints_stepping_and_closure_bindings() {
    let source = r#"function outer() {
    const captured = 7;
    return function inner(value) {
        const local = value + captured;
        console.log(local);
        return local;
    };
}
const inner = outer();
inner(1);
inner(2);
"#;
    let mut runtime = Runtime::start(source, "mjs");
    let mut client = runtime.connect();
    client.attach();
    let sources = client.ok("thread", "sources", json!({}));
    let url = sources["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|source| {
            source["url"]
                .as_str()
                .is_some_and(|url| url.ends_with("main.mjs"))
        })
        .unwrap()["url"]
        .clone();
    client.ok(
        "breakpoints",
        "setBreakpoint",
        json!({"location":{"sourceUrl":url,"line":5},"options":{"condition":"value === 2"}}),
    );
    client.ok("thread", "resume", json!({}));
    let paused = client.event("paused");
    assert_eq!(paused["why"]["type"], "breakpoint");
    let frame = paused["frame"]["actor"].as_str().unwrap();
    assert_eq!(client.evaluate("local + captured", Some(frame)), 16.0);
    let scopes = client.ok(frame, "getEnvironment", json!({}));
    assert!(scopes.to_string().contains("captured"));
    assert_eq!(client.evaluate("value = 10; value", Some(frame)), 10.0);
    client.ok("thread", "resume", json!({"resumeLimit":{"type":"next"}}));
    let stepped = client.event("paused");
    assert_eq!(stepped["why"]["type"], "resumeLimit");
    client.ok(
        "breakpoints",
        "removeBreakpoint",
        json!({"location":{"sourceUrl":url,"line":5}}),
    );
    client.ok("thread", "resume", json!({}));
    let output = runtime.finish();
    assert!(output.contains('8') && output.contains('9'), "{output}");
}

#[test]
fn async_debugger_and_exception_pauses() {
    let source = r#"await Promise.resolve();
await new Promise(resolve => setTimeout(resolve, 1));
let value = 21;
debugger;
try { throw new Error('caught'); } catch {}
console.log(value * 2);
"#;
    let mut runtime = Runtime::start(source, "mjs");
    let mut client = runtime.connect();
    client.attach();
    client.ok(
        "threadConfiguration",
        "updateConfiguration",
        json!({"configuration":{"pauseOnExceptions":true,"ignoreCaughtExceptions":false}}),
    );
    client.ok("thread", "resume", json!({}));
    let paused = client.event("paused");
    assert_eq!(paused["why"]["type"], "debuggerStatement");
    assert_eq!(
        client.evaluate("value", paused["frame"]["actor"].as_str()),
        21.0
    );
    client.ok("thread", "resume", json!({}));
    assert_eq!(client.event("paused")["why"]["type"], "exception");
    client.ok(
        "threadConfiguration",
        "updateConfiguration",
        json!({"configuration":{"pauseOnExceptions":false}}),
    );
    client.ok("thread", "resume", json!({}));
    assert!(runtime.finish().contains("42"));
}

#[test]
#[cfg(feature = "typescript")]
fn typescript_sources_and_mapped_breakpoint() {
    let mut runtime = Runtime::start(
        "interface Item { value: number; }\nconst item: Item = { value: 42 };\nconsole.log(item.value);\n",
        "ts",
    );
    let mut client = runtime.connect();
    client.attach();
    let sources = client.ok("thread", "sources", json!({}));
    let source = sources["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|source| {
            source["url"]
                .as_str()
                .is_some_and(|url| url.contains("main.ts"))
        })
        .unwrap();
    assert!(
        source["sourceMapURL"]
            .as_str()
            .unwrap()
            .starts_with("data:application/json;base64,")
    );
    let actor = source["actor"].as_str().unwrap();
    let content = client.ok(actor, "source", json!({}));
    assert!(
        !content["source"]
            .as_str()
            .unwrap()
            .contains("interface Item")
    );
    let lines = client.ok(actor, "getBreakableLines", json!({}));
    assert!(!lines["lines"].as_array().unwrap().is_empty());
    client.ok("thread", "resume", json!({}));
    assert!(runtime.finish().contains("42"));
}

#[test]
fn memory_errors_disconnect_and_reconnect() {
    let mut runtime = Runtime::start(
        "setTimeout(() => { debugger; console.log('reconnected'); }, 500);\n",
        "mjs",
    );
    let mut client = runtime.connect();
    client.attach();
    let statistics = client.ok("memory", "measure", json!({}));
    assert!(statistics["heapUsed"].as_u64().unwrap() > 0);
    assert!(statistics["heapTotal"].as_u64().unwrap() >= statistics["heapUsed"].as_u64().unwrap());
    assert!(
        !client.ok("memory", "takeCensus", json!({}))["allocators"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        client.request("memory", "startRecordingAllocations", json!({}))["error"],
        "unsupported"
    );
    assert_eq!(
        client.request("missing", "resume", json!({}))["error"],
        "noSuchActor"
    );
    assert_eq!(
        client.request("thread", "resume", json!({"resumeLimit":{"type":"wrong"}}))["error"],
        "badParameterType"
    );
    drop(client);
    let mut client = runtime.connect();
    client.ok("thread", "attach", json!({}));
    let paused = client.event("paused");
    assert_eq!(paused["why"]["type"], "debuggerStatement");
    client.ok("thread", "resume", json!({}));
    assert!(runtime.finish().contains("reconnected"));
    assert!(TcpStream::connect(runtime.address).is_err());
}

#[test]
fn heap_snapshots_transfer_real_sizes_edges_and_expire_with_the_session() {
    let runtime = Runtime::start(
        r#"
        globalThis.retained = { bytes: new Uint8Array(128 * 1024) };
        debugger;
        setInterval(() => {}, 1000);
        "#,
        "mjs",
    );
    let mut client = runtime.connect();
    client.attach();
    assert_eq!(
        client.ok("root", "getRoot", json!({}))["heapSnapshotFileActor"],
        "heapSnapshotFile"
    );
    client.ok("thread", "resume", json!({}));
    client.event("paused");
    client.ok("memory", "forceGarbageCollection", json!({}));
    let snapshot = client.ok("memory", "saveHeapSnapshot", json!({}));
    let id = snapshot["snapshotId"].as_str().unwrap();
    assert!(
        id.chars()
            .all(|character| character.is_ascii_digit() || character == '-')
    );
    let bytes = client.heap_snapshot(id);
    assert_eq!(&bytes[..2], &[0x1f, 0x8b]);
    let mut decoded = Vec::new();
    flate2::read::GzDecoder::new(bytes.as_slice())
        .read_to_end(&mut decoded)
        .unwrap();

    fn varint(bytes: &mut &[u8]) -> u64 {
        let mut value = 0;
        for shift in (0..70).step_by(7) {
            let byte = bytes[0];
            *bytes = &bytes[1..];
            value |= u64::from(byte & 127) << shift;
            if byte & 128 == 0 {
                return value;
            }
        }
        panic!("Invalid protobuf varint");
    }
    fn message<'a>(bytes: &mut &'a [u8]) -> &'a [u8] {
        let length = varint(bytes) as usize;
        let (message, rest) = bytes.split_at(length);
        *bytes = rest;
        message
    }
    let mut stream = decoded.as_slice();
    let metadata = message(&mut stream);
    assert!(!metadata.is_empty());
    let mut ids = std::collections::HashSet::new();
    let mut edges = Vec::new();
    let mut total_size = 0;
    while !stream.is_empty() {
        let mut node = message(&mut stream);
        let mut id = None;
        let mut size = None;
        let mut has_type = false;
        while !node.is_empty() {
            let field = varint(&mut node);
            match (field >> 3, field & 7) {
                (1, 0) => id = Some(varint(&mut node)),
                (4, 0) => size = Some(varint(&mut node)),
                (2, 2) => {
                    let name = message(&mut node);
                    assert_eq!(name.len() % 2, 0);
                    has_type = true;
                }
                (5, 2) => {
                    let mut edge = message(&mut node);
                    assert_eq!(varint(&mut edge), 8);
                    edges.push(varint(&mut edge));
                }
                (_, 0) => {
                    varint(&mut node);
                }
                (_, 2) => {
                    message(&mut node);
                }
                _ => panic!("Unexpected protobuf wire type"),
            }
        }
        assert!(has_type);
        assert!(ids.insert(id.unwrap()));
        let size = size.unwrap();
        assert!(id == Some(0) || size > 0);
        total_size += size;
    }
    assert!(ids.contains(&0));
    assert!(ids.len() > 100);
    assert!(total_size >= 128 * 1024);
    assert!(edges.iter().all(|edge| ids.contains(edge)));
    assert_eq!(client.heap_snapshot(id), bytes);
    let next = client.ok("memory", "saveHeapSnapshot", json!({}));
    assert_ne!(next["snapshotId"], id);
    assert_eq!(
        client.request(
            "heapSnapshotFile",
            "transferHeapSnapshot",
            json!({"snapshotId":id})
        )["error"],
        "noSuchSnapshot"
    );
    drop(client);
    let mut client = runtime.connect();
    assert_eq!(
        client.request(
            "heapSnapshotFile",
            "transferHeapSnapshot",
            json!({"snapshotId":next["snapshotId"]})
        )["error"],
        "noSuchSnapshot"
    );
}

#[test]
fn queued_reconnection_resumes_the_old_pause_before_attaching() {
    let mut runtime = Runtime::start(
        r#"globalThis.executed = true;
while (!globalThis.reconnected) {
    await new Promise(resolve => setTimeout(resolve, 1));
}
debugger;
console.log('reconnected');
"#,
        "mjs",
    );
    let mut first = runtime.connect();
    first.attach();
    let mut second = runtime.connect();

    // The evaluation reply is sent before execution. Hold the VM in evaluation while
    // the socket thread queues the first disconnect and replacement attach.
    first.ok(
        "console",
        "evaluateJSAsync",
        json!({
            "text": r#"{
    const end = Date.now() + 200;

    while (Date.now() < end) {}
}"#,
        }),
    );
    drop(first);
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let response = second.request("thread", "attach", json!({}));
        if response.get("error").is_none() {
            break;
        }
        assert_eq!(response["error"], "wrongState");
        assert!(
            Instant::now() < deadline,
            "The old controller was not released"
        );
    }
    second.evaluate("globalThis.reconnected = true", None);
    let paused = second.event("paused");
    assert_eq!(paused["why"]["type"], "debuggerStatement");
    assert_eq!(second.evaluate("executed", None), true);
    second.ok("thread", "resume", json!({}));
    assert!(runtime.finish().contains("reconnected"));
}

#[test]
fn cli_rejects_protocols_port_conflicts_and_denied_inspector() {
    for arguments in [
        vec!["--inspect-protocol=cdp", "-e", ""],
        vec!["--inspect=1023", "-e", ""],
        vec!["--deny-inspector", "--inspect=127.0.0.1:0", "-e", ""],
    ] {
        let output = Command::new(env!("CARGO_BIN_EXE_tuki"))
            .args(arguments)
            .output()
            .unwrap();
        assert!(!output.status.success());
    }
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_tuki"))
        .arg(format!("--inspect={}", listener.local_addr().unwrap()))
        .args(["-e", ""])
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("Cannot start RDP inspector"));
}

#[test]
fn pending_module_breakpoints_source_retrieval_and_step_into_out() {
    let mut runtime = Runtime::start(
        "await import('./dynamic.mjs');\nconsole.log('finished');\n",
        "mjs",
    );
    let module = runtime._directory.path().join("dynamic.mjs");
    std::fs::write(
        &module,
        r#"function nested(value) {
    return value + 1;
}
const result = nested(41);
console.log(result);
"#,
    )
    .unwrap();
    let mut client = runtime.connect();
    client.attach();
    let sources = client.ok("thread", "sources", json!({}));
    let entry = sources["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|source| {
            source["url"]
                .as_str()
                .is_some_and(|url| url.ends_with("/main.mjs"))
        })
        .unwrap();
    // Use the target's spelling, including Windows short names and URL escaping.
    // std::fs::canonicalize expands short names that the module loader preserves.
    let url = reqwest::Url::parse(entry["url"].as_str().unwrap())
        .unwrap()
        .join("dynamic.mjs")
        .unwrap()
        .to_string();
    client.ok(
        "breakpoints",
        "setBreakpoint",
        json!({"location":{"sourceUrl":url,"line":4},"options":{
            "condition": null,
            "logValue": null,
            "showStacktrace": false,
        }}),
    );
    client.ok("thread", "resume", json!({}));
    let paused = client.event("paused");
    assert_eq!(paused["why"]["type"], "breakpoint");
    assert_eq!(paused["frame"]["where"]["line"], 4);
    let sources = client.ok("thread", "sources", json!({}));
    let module_source = sources["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|source| source["actor"] == paused["frame"]["where"]["actor"])
        .unwrap();
    assert_eq!(module_source["url"], url);
    let mut entered = false;
    for _ in 0..8 {
        client.ok("thread", "resume", json!({"resumeLimit":{"type":"step"}}));
        let paused = client.event("paused");
        assert_eq!(paused["why"]["type"], "resumeLimit");
        if paused["frame"]["displayName"] == "nested" {
            entered = true;
            break;
        }
    }
    assert!(entered, "Step into did not enter the nested function");
    client.ok("thread", "resume", json!({"resumeLimit":{"type":"finish"}}));
    assert_eq!(client.event("paused")["why"]["type"], "resumeLimit");
    client.ok(
        "breakpoints",
        "removeBreakpoint",
        json!({"location":{"sourceUrl":url,"line":4}}),
    );
    client.ok("thread", "resume", json!({}));
    let output = runtime.finish();
    assert!(output.contains("42") && output.contains("finished"));
}

#[test]
#[cfg(feature = "typescript")]
fn source_map_breakpoint_uses_original_typescript_location() {
    let source = r#"interface Entry { count: number; }

const entry: Entry = { count: 42 };

console.log(entry.count);
"#;
    let mut runtime = Runtime::start(source, "ts");
    let mut client = runtime.connect();
    client.attach();
    let sources = client.ok("thread", "sources", json!({}));
    let source = sources["sources"]
        .as_array()
        .unwrap()
        .iter()
        .find(|source| {
            source["url"]
                .as_str()
                .is_some_and(|url| url.contains("main.ts"))
        })
        .unwrap();
    let original = source["sourceMapBaseURL"].clone();
    client.ok(
        "breakpoints",
        "setBreakpoint",
        json!({"location":{"sourceUrl":original,"line":5},"options":{}}),
    );
    client.ok("thread", "resume", json!({}));
    let paused = client.event("paused");
    assert_eq!(paused["why"]["type"], "breakpoint");
    assert_eq!(
        client.evaluate("entry.count", paused["frame"]["actor"].as_str()),
        42.0
    );
    client.ok("thread", "resume", json!({}));
    assert!(runtime.finish().contains("42"));
}

#[test]
fn expired_frames_and_objects_are_rejected_and_console_handles_can_be_released() {
    let mut runtime = Runtime::start(
        r#"let phase = 0;
debugger;
await new Promise(resolve => setTimeout(resolve, 20));
debugger;
console.log('done');
"#,
        "mjs",
    );
    let mut client = runtime.connect();
    let paused = client.attach();
    let frame = paused["frame"]["actor"].as_str().unwrap().to_owned();
    let paused_object = client.evaluate("({ paused: true })", Some(&frame))["actor"]
        .as_str()
        .unwrap()
        .to_owned();
    let console_object = client.evaluate("({ console: true })", None)["actor"]
        .as_str()
        .unwrap()
        .to_owned();
    client.ok(&console_object, "release", json!({}));
    assert_eq!(
        client.request(&console_object, "prototypeAndProperties", json!({}))["error"],
        "noSuchActor"
    );
    client.ok("thread", "resume", json!({}));
    client.event("paused");
    assert_eq!(
        client.request(&frame, "getEnvironment", json!({}))["error"],
        "noSuchActor"
    );
    assert_eq!(
        client.request(&paused_object, "prototypeAndProperties", json!({}))["error"],
        "noSuchActor"
    );
    client.ok("thread", "resume", json!({}));
    client.event("paused");
    client.ok("thread", "resume", json!({}));
    assert!(runtime.finish().contains("done"));
}

#[test]
fn watcher_discovery_thread_resources_and_console_forwarding() {
    let mut runtime = Runtime::start(
        "console.log('first');\nconsole.log('second');\ndebugger;\n",
        "mjs",
    );
    let mut client = runtime.connect();
    let root = client.ok("root", "getRoot", json!({}));
    assert_eq!(root["deviceActor"], "device");
    client.ok("device", "getDescription", json!({}));
    client.ok("tab", "getWatcher", json!({}));
    let configuration = client.ok("watcher", "getTargetConfigurationActor", json!({}));
    let configuration = &configuration["configuration"];
    assert_eq!(configuration["traits"]["supportedOptions"], json!({}));
    let configuration_actor = configuration["actor"].as_str().unwrap();
    // Firefox sends these preferences during toolbox startup regardless of supportedOptions.
    let applied = client.ok(
        configuration_actor,
        "updateConfiguration",
        json!({
            "configuration": {
                "cacheDisabled": false,
                "customFormatters": false,
                "serviceWorkersTestingEnabled": false,
                "useSimpleHighlightersForReducedMotion": false,
                "isTracerFeatureEnabled": false,
                "networkBodyLimit": 1048576,
            },
        }),
    );
    assert_eq!(applied["configuration"], json!({}));
    assert_eq!(
        client.ok(configuration_actor, "isJavascriptEnabled", json!({}))["javascriptEnabled"],
        true
    );
    let thread = client.ok("watcher", "getThreadConfigurationActor", json!({}));
    client.ok(
        thread["configuration"]["actor"].as_str().unwrap(),
        "updateConfiguration",
        json!({
            "configuration": {
                "shouldPauseOnDebuggerStatement": true,
                "pauseOnExceptions": false,
                "ignoreCaughtExceptions": true,
                "shouldIncludeSavedFrames": true,
                "shouldIncludeAsyncLiveFrames": false,
                "skipBreakpoints": false,
                "logEventBreakpoints": false,
                "pauseOverlay": true,
            },
        }),
    );
    client.ok("watcher", "watchTargets", json!({"targetType":"frame"}));
    let target = client.event("target-available-form");
    assert_eq!(target["target"]["threadActor"], "thread");
    client.ok(
        "watcher",
        "watchResources",
        json!({"resourceTypes":["source","thread-state","console-message"]}),
    );
    loop {
        let event = client.event("resources-available-array");
        if event["array"][0][0] == "thread-state" && event["array"][0][1][0]["state"] == "paused" {
            break;
        }
    }
    client.ok("thread", "resume", json!({}));
    let mut messages = Vec::new();
    loop {
        let event = client.event("resources-available-array");
        let resource = &event["array"][0];
        if resource[0] == "console-message" {
            messages.extend(resource[1].as_array().unwrap().iter().cloned());
        }
        if resource[0] == "thread-state" && resource[1][0]["state"] == "paused" {
            break;
        }
    }
    assert_eq!(messages.len(), 2, "{messages:?}");
    assert_eq!(messages[0]["resourceType"], "console-message");
    assert_eq!(messages[0]["level"], "log");
    assert_eq!(messages[0]["arguments"], json!(["first\n"]));
    assert_eq!(messages[1]["arguments"], json!(["second\n"]));
    assert!(messages[0].get("message").is_none());
    client.ok("thread", "resume", json!({}));
    runtime.finish();
}

#[test]
fn console_awaits_firefox_mapped_expressions_without_blocking_the_event_loop() {
    let runtime = Runtime::start("setInterval(() => {}, 1000);\ndebugger;\n", "mjs");
    let mut client = runtime.connect();
    client.attach();
    client.ok("thread", "resume", json!({}));
    client.event("paused");
    client.ok(
        "console",
        "startListeners",
        json!({"listeners":["ConsoleAPI"]}),
    );

    client.ok(
        "console",
        "evaluateJSAsync",
        json!({"text":"console.log('synchronous log')"}),
    );
    assert_eq!(client.read()["type"], "consoleAPICall");
    assert_eq!(client.read()["type"], "evaluationResult");

    let result = client.ok(
        "console",
        "evaluateJSAsync",
        json!({
            "text": r#"(async () => {
            await new Promise(resolve => setTimeout(resolve, 25));
            console.log('awaited log');
            return { devtoolsWrappedAwaitResultValue: 42 };
        })()"#,
            "mapped": { "await": true, "awaitResultWrapped": true },
        }),
    );
    // Promise jobs and application timers remain suspended until the user resumes.
    client.ok("memory", "measure", json!({}));
    client.ok("thread", "resume", json!({}));
    let evaluation = client.event("evaluationResult");
    assert_eq!(evaluation["resultID"], result["resultID"]);
    assert_eq!(evaluation["result"].as_f64(), Some(42.0));
    assert_eq!(evaluation["hasException"], false);
    let message = client.event("consoleAPICall");
    assert_eq!(message["message"]["arguments"], json!(["awaited log\n"]));

    client.ok(
        "console",
        "evaluateJSAsync",
        json!({
            "text": r#"(async () => {
            await 0;
            throw 'rejected evaluation';
        })()"#,
            "mapped": { "await": true },
        }),
    );
    let rejected = client.event("evaluationResult");
    assert_eq!(rejected["hasException"], true);
    assert_eq!(rejected["exception"], "rejected evaluation");

    // An ordinary promise expression remains inspectable rather than being awaited.
    assert_eq!(
        client.evaluate("Promise.resolve(7)", None)["class"],
        "Promise"
    );
    client.ok(
        "console",
        "evaluateJSAsync",
        json!({
            "text": "(async () => ({ devtoolsWrappedAwaitResultValue: Promise.resolve(7) }))()",
            "mapped": { "await": true, "awaitResultWrapped": true },
        }),
    );
    assert_eq!(
        client.event("evaluationResult")["result"]["class"],
        "Promise"
    );
}

#[test]
fn firefox_storage_resources_read_edit_and_report_real_runtime_stores() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("local-storage.sqlite");
    let option = format!("--localstorage-file={}", path.display());
    let runtime = Runtime::fixture("setInterval(() => {}, 1000);\n", "mjs", &[], &[&option]);
    let mut client = runtime.connect();
    client.attach();
    client.ok("tab", "getWatcher", json!({}));
    client.ok("watcher", "watchTargets", json!({"targetType":"frame"}));
    client.event("target-available-form");
    client.ok(
        "watcher",
        "watchResources",
        json!({
            "resourceTypes": ["local-storage", "session-storage"],
        }),
    );
    let host = "tuki-debugger://runtime/1";
    for kind in ["localStorage", "sessionStorage"] {
        let resource = client.event("resources-available-array")["array"][0][1][0].clone();
        assert_eq!(resource["actor"], kind);
        assert_eq!(resource["resourceKey"], kind);
        assert_eq!(resource["hosts"][host], json!([]));
        assert_eq!(resource["traits"]["supportsAddItem"], true);
    }
    client.evaluate(
        "sessionStorage.setItem('answer', '42'); localStorage.setItem('persisted', 'yes')",
        None,
    );
    let update = client.event("storesUpdate");
    assert!(update["data"]["added"].is_object(), "{update}");
    for (actor, key, value) in [
        ("sessionStorage", "answer", "42"),
        ("localStorage", "persisted", "yes"),
    ] {
        assert_eq!(
            client.ok(actor, "getFields", json!({}))["value"][0]["editable"],
            true
        );
        let objects = client.ok(actor, "getStoreObjects", json!({ "host": host }));
        assert_eq!(objects["total"], 1);
        assert_eq!(objects["data"], json!([{ "name": key, "value": value }]));
    }
    client.ok(
        "sessionStorage",
        "editItem",
        json!({ "data": {
            "host": host, "field": "name", "oldValue": "answer",
            "items": { "name": "renamed", "value": "43" },
        }}),
    );
    assert_eq!(
        client.evaluate("sessionStorage.getItem('answer')", None)["type"],
        "null"
    );
    assert_eq!(
        client.evaluate("sessionStorage.getItem('renamed')", None),
        "43"
    );
    let missing = client.ok(
        "sessionStorage",
        "getStoreObjects",
        json!({
            "host": host, "names": ["answer"], "options": { "offset": 0, "size": 1 },
        }),
    );
    assert_eq!(missing["data"], json!([]));
    client.ok(
        "sessionStorage",
        "addItem",
        json!({"host":host,"guid":"added"}),
    );
    assert_eq!(
        client.evaluate("sessionStorage.getItem('added')", None),
        "value"
    );
    client.ok(
        "sessionStorage",
        "removeItem",
        json!({"host":host,"name":"renamed"}),
    );
    client.ok("sessionStorage", "removeAll", json!({"host":host}));
    assert_eq!(
        client.event("storesCleared")["data"]["clearedHostsOrPaths"],
        json!([host])
    );
    assert_eq!(
        client.evaluate("sessionStorage.length", None).as_f64(),
        Some(0.0)
    );
    assert_eq!(
        client.request(
            "localStorage",
            "getStoreObjects",
            json!({"host":"file:///private"})
        )["error"],
        "badParameterType"
    );
    assert_eq!(
        client.request(
            "sessionStorage",
            "getStoreObjects",
            json!({"host":host,"names":[false]})
        )["error"],
        "badParameterType"
    );
    client.ok(
        "watcher",
        "unwatchResources",
        json!({"resourceTypes":["local-storage","session-storage"]}),
    );
    assert_eq!(
        client.request("sessionStorage", "getFields", json!({}))["error"],
        "noSuchActor"
    );
    drop(client);
    drop(runtime);

    let runtime = Runtime::fixture("setInterval(() => {}, 1000);\n", "mjs", &[], &[&option]);
    let mut client = runtime.connect();
    client.attach();
    assert_eq!(
        client.evaluate("localStorage.getItem('persisted')", None),
        "yes"
    );
    assert_eq!(
        client.evaluate("sessionStorage.length", None).as_f64(),
        Some(0.0)
    );
}

#[test]
fn storage_inspection_uses_private_native_handles_and_respects_missing_configuration() {
    let runtime = Runtime::start(
        r#"
        import { DatabaseSync } from 'node:sqlite';
        globalThis.DatabaseSync = DatabaseSync;
        debugger;
        setInterval(() => {}, 1000);
        "#,
        "mjs",
    );
    let mut client = runtime.connect();
    client.attach();
    client.ok("thread", "resume", json!({}));
    client.event("paused");
    let injected = format!(
        "--localstorage-file={}/unexpected.sqlite",
        runtime._directory.path().display()
    );
    client.evaluate(
        &format!("process.execArgv.push({});", json!(injected)),
        None,
    );
    client.evaluate("sessionStorage.setItem('safe', 'value')", None);
    client.evaluate(r#"
        for (const key of ['prepare', 'exec']) {
            DatabaseSync.prototype[key] = () => { throw new Error('mutable database method'); };
        }
        Object.getPrototypeOf(sessionStorage).getItem = () => { throw new Error('mutable Storage method'); };
        Object.prototype.toJSON = () => { throw new Error('mutable toJSON'); };
        globalThis.sessionStorage = { getItem() { throw new Error('replacement storage'); } };
    "#, None);
    client.ok("tab", "getWatcher", json!({}));
    client.ok("watcher", "watchTargets", json!({"targetType":"frame"}));
    client.event("target-available-form");
    client.ok(
        "watcher",
        "watchResources",
        json!({"resourceTypes":["local-storage","session-storage"]}),
    );
    let resource = client.event("resources-available-array")["array"][0][1][0].clone();
    assert_eq!(resource["actor"], "sessionStorage");
    assert_eq!(
        client.request("localStorage", "getFields", json!({}))["error"],
        "noSuchActor"
    );
    let objects = client.ok(
        "sessionStorage",
        "getStoreObjects",
        json!({"host":"tuki-debugger://runtime/1"}),
    );
    assert_eq!(
        objects["data"],
        json!([{ "name": "safe", "value": "value" }])
    );
}

#[test]
fn storage_inspection_does_not_grant_sqlite_permissions() {
    let mut runtime = Runtime::fixture(
        "globalThis.done = true;\n",
        "mjs",
        &[],
        &[
            "--permissions",
            "--allow-inspector",
            "--deny-read",
            "--deny-write",
            "--no-prompt",
        ],
    );
    let mut client = runtime.connect();
    client.attach();
    client.ok("tab", "getWatcher", json!({}));
    client.ok("watcher", "watchTargets", json!({"targetType":"frame"}));
    client.event("target-available-form");
    let error = client.request(
        "watcher",
        "watchResources",
        json!({
            "resourceTypes": ["session-storage"],
        }),
    );
    assert_eq!(error["error"], "storageError");
    assert!(
        error["message"].as_str().unwrap().contains("read"),
        "{error}"
    );
    assert_eq!(client.evaluate("1 + 1", None).as_f64(), Some(2.0));
    drop(client);
    runtime.finish();
}

#[test]
fn invalid_storage_rows_do_not_invoke_user_serialization_methods() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("storage.sqlite");
    let option = format!("--localstorage-file={}", path.display());
    let runtime = Runtime::fixture(
        r#"
        import { DatabaseSync } from 'node:sqlite';
        globalThis.DatabaseSync = DatabaseSync;
        debugger;
        setInterval(() => {}, 1000);
    "#,
        "mjs",
        &[],
        &[&option],
    );
    let mut client = runtime.connect();
    client.attach();
    client.ok("thread", "resume", json!({}));
    client.event("paused");
    client.evaluate(
        &format!(
            "globalThis.storagePath = {};",
            json!(path.to_str().unwrap())
        ),
        None,
    );
    client.evaluate(
        r#"
        const db = new DatabaseSync(globalThis.storagePath);
        db.exec(`
            CREATE TABLE tuki_web_storage (
                key TEXT UNIQUE NOT NULL,
                value TEXT NOT NULL,
                size INTEGER NOT NULL
            );
            INSERT INTO tuki_web_storage VALUES ('"bad"', '{"bad":true}', 16);
        `);
        db.close();
        globalThis.toJSONCalled = 0;
        Object.prototype.toJSON = () => {
            globalThis.toJSONCalled += 1;
            return 'called';
        };
    "#,
        None,
    );
    client.ok("tab", "getWatcher", json!({}));
    client.ok("watcher", "watchTargets", json!({"targetType":"frame"}));
    client.event("target-available-form");
    let error = client.request(
        "watcher",
        "watchResources",
        json!({
            "resourceTypes": ["local-storage"],
        }),
    );
    assert_eq!(error["error"], "storageError");
    assert!(
        error["message"].as_str().unwrap().contains("strings"),
        "{error}"
    );
    assert_eq!(
        client.evaluate("globalThis.toJSONCalled", None).as_f64(),
        Some(0.0)
    );
}

#[test]
fn awaited_frame_results_survive_resume_and_pending_evaluations_are_bounded() {
    let runtime = Runtime::start(
        r#"
        function main() {
            const local = 42;
            debugger;
        }
        main();
        setInterval(() => { globalThis.ticks = (globalThis.ticks || 0) + 1; }, 5);
    "#,
        "mjs",
    );
    let mut client = runtime.connect();
    client.attach();
    client.ok("thread", "resume", json!({}));
    let pause = client.event("paused");
    let frame = pause["frame"]["actor"].as_str().unwrap();
    client.ok(
        "console",
        "evaluateJSAsync",
        json!({
            "text": r#"(async () => {
            await new Promise(resolve => setTimeout(resolve, 5));
            return { devtoolsWrappedAwaitResultValue: local };
        })()"#,
            "frameActor": frame, "mapped": { "await": true, "awaitResultWrapped": true },
        }),
    );
    client.ok("thread", "resume", json!({}));
    assert_eq!(
        client.event("evaluationResult")["result"].as_f64(),
        Some(42.0)
    );
    for _ in 0..64 {
        client.ok(
            "console",
            "evaluateJSAsync",
            json!({
                "text":"new Promise(() => {})", "mapped": { "await": true },
            }),
        );
    }
    assert_eq!(
        client.request(
            "console",
            "evaluateJSAsync",
            json!({
                "text": "new Promise(() => {})", "mapped": { "await": true },
            })
        )["error"],
        "resourceLimit"
    );
    drop(client);
    let mut client = runtime.connect();
    client.ok("thread", "attach", json!({}));
    client.ok("thread", "interrupt", json!({"when":"onNext"}));
    client.event("paused");
    assert_eq!(client.evaluate("42", None).as_f64(), Some(42.0));
    client.ok("memory", "forceCycleCollection", json!({}));
    assert_eq!(
        client.request(
            "console",
            "evaluateJSAsync",
            json!({
                "text": "42", "mapped": { "await": "invalid" },
            })
        )["error"],
        "badParameterType"
    );
}

#[test]
fn target_configuration_filters_unavailable_options_and_rejects_malformed_requests() {
    let mut runtime = Runtime::start("console.log('configured');\n", "mjs");
    let mut client = runtime.connect();
    client.attach();
    let actor = "targetConfiguration";

    for configuration in [
        json!({}),
        json!({"cacheDisabled":true,"futureOption":{"enabled":true}}),
    ] {
        let response = client.ok(
            actor,
            "updateConfiguration",
            json!({"configuration":configuration}),
        );
        assert_eq!(response["configuration"], json!({}));
    }
    for configuration in [
        Value::Null,
        json!([]),
        json!(false),
        json!(1),
        json!("invalid"),
    ] {
        let response = client.request(
            actor,
            "updateConfiguration",
            json!({"configuration":configuration}),
        );
        assert_eq!(response["error"], "badParameterType");
    }
    assert_eq!(
        client.request(actor, "updateConfiguration", json!({}))["error"],
        "badParameterType"
    );
    assert_eq!(
        client.request(actor, "unknownMethod", json!({}))["error"],
        "unrecognizedPacketType"
    );
    let configuration = client.ok("watcher", "getTargetConfigurationActor", json!({}));
    assert_eq!(configuration["configuration"]["configuration"], json!({}));
    client.ok("thread", "resume", json!({}));
    assert!(runtime.finish().contains("configured"));
}

#[test]
fn thread_configuration_keeps_execution_options_and_rejects_invalid_values() {
    let mut runtime = Runtime::start(
        "const ready = true;\ndebugger;\nconsole.log('configured');\n",
        "mjs",
    );
    let mut client = runtime.connect();
    client.attach();
    client.ok(
        "threadConfiguration",
        "updateConfiguration",
        json!({"configuration": {
            "shouldPauseOnDebuggerStatement": false,
            "shouldIncludeSavedFrames": true,
            "shouldIncludeAsyncLiveFrames": true,
            "pauseOverlay": true,
            "futureOption": {"enabled": true},
        }}),
    );
    assert_eq!(
        client.request(
            "threadConfiguration",
            "updateConfiguration",
            json!({
                "configuration":{"shouldPauseOnDebuggerStatement":"invalid"}
            })
        )["error"],
        "badParameterType"
    );
    client.ok("thread", "resume", json!({}));
    assert!(runtime.finish().contains("configured"));
}

#[test]
fn watchers_replay_an_existing_pause_after_thread_attachment() {
    let mut runtime = Runtime::start("console.log('replayed');\n", "mjs");
    let mut client = runtime.connect();
    let paused = client.attach();
    client.ok("watcher", "watchTargets", json!({"targetType":"frame"}));
    client.event("target-available-form");
    client.ok(
        "watcher",
        "watchResources",
        json!({"resourceTypes":["thread-state"]}),
    );
    let resource = client.event("resources-available-array");
    assert_eq!(resource["array"][0][0], "thread-state");
    let state = &resource["array"][0][1][0];
    assert_eq!(state["state"], "paused");
    assert_eq!(state["frame"], paused["frame"]);
    assert_eq!(state["why"], paused["why"]);
    client.ok("thread", "resume", json!({}));
    let resource = client.event("resources-available-array");
    assert_eq!(resource["array"][0][1][0]["state"], "resumed");
    assert!(runtime.finish().contains("replayed"));
}

#[test]
fn heap_graph_has_real_roots_edges_and_retaining_paths() {
    let mut runtime = Runtime::start("console.log('done');\n", "mjs");
    let mut client = runtime.connect();
    client.attach();
    client.evaluate("globalThis.retained = { child: { value: 42 } }", None);
    let graph = client.ok("memory", "getHeapGraph", json!({}));
    let nodes = graph["nodes"].as_array().unwrap();
    assert!(nodes.iter().any(|node| node["root"].is_string()));
    let node = nodes
        .iter()
        .find(|node| !node["edges"].as_array().unwrap().is_empty())
        .unwrap();
    let id = node["id"].as_u64().unwrap();
    let path = client.ok("memory", "getRetainingPath", json!({"nodeId":id}));
    assert_eq!(path["path"].as_array().unwrap().last().unwrap(), id);
    client.ok("memory", "releaseHeapGraph", json!({}));
    assert_eq!(
        client.request("memory", "getRetainingPath", json!({"nodeId":id}))["error"],
        "wrongState"
    );
    client.ok("thread", "resume", json!({}));
    runtime.finish();
}

#[test]
fn malformed_wire_packets_do_not_block_new_connections() {
    let mut runtime = Runtime::start("console.log('recovered');\n", "mjs");
    for bytes in [b"x:".as_slice(), b"999999999:", b"1:{", b"0:"] {
        let mut client = runtime.connect();
        client.stream.write_all(bytes).unwrap();
        let mut byte = [0];
        let closed = client.stream.read(&mut byte);
        assert!(
            matches!(closed, Ok(0))
                || closed.is_err_and(|error| error.kind() == std::io::ErrorKind::ConnectionReset)
        );
    }
    let mut client = runtime.connect();
    client.send(json!({"to":"thread"}));
    assert_eq!(client.read()["error"], "badParameterType");
    client.attach();
    client.ok("thread", "resume", json!({}));
    assert!(runtime.finish().contains("recovered"));
}

#[test]
fn step_over_await_reaches_the_async_continuation() {
    let source = r#"async function work() {
    let local = 1;
    debugger;
    await new Promise(resolve => setTimeout(resolve, 30));
    local += 1;
    return local;
}
setTimeout(() => console.log('other task'), 5);
console.log(await work());
"#;
    let mut runtime = Runtime::start(source, "mjs");
    let mut client = runtime.connect();
    client.attach();
    client.ok("thread", "resume", json!({}));
    let paused = client.event("paused");
    assert_eq!(paused["why"]["type"], "debuggerStatement");
    client.ok("thread", "resume", json!({"resumeLimit":{"type":"next"}}));
    let paused = client.event("paused");
    assert_eq!(paused["frame"]["where"]["line"], 4);
    client.ok("thread", "resume", json!({"resumeLimit":{"type":"next"}}));
    let paused = client.event("paused");
    assert_eq!(paused["why"]["type"], "resumeLimit");
    assert_eq!(paused["frame"]["where"]["line"], 5);
    assert_eq!(
        client.evaluate("local", paused["frame"]["actor"].as_str()),
        1.0
    );
    client.ok("thread", "resume", json!({}));
    let output = runtime.finish();
    assert!(output.contains("other task") && output.contains('2'));
}

#[test]
fn interrupt_and_evaluation_respond_during_continuous_execution() {
    let source = r#"globalThis.running = true;
while (globalThis.running) {}
await new Promise(resolve => setTimeout(resolve, 20));
console.log('stopped');
"#;
    let mut runtime = Runtime::start(source, "mjs");
    let mut client = runtime.connect();
    client.attach();
    client.ok("thread", "resume", json!({}));
    client.ok("memory", "measure", json!({}));
    client.ok("thread", "interrupt", json!({"when":"onNext"}));
    assert_eq!(client.event("paused")["why"]["type"], "interrupted");
    client.ok("thread", "resume", json!({}));
    assert_eq!(client.evaluate("globalThis.running = false", None), false);
    assert!(runtime.finish().contains("stopped"));
}

#[test]
fn pipelined_resume_invalidates_frames_before_processing_more_commands() {
    let mut runtime = Runtime::start(
        "let value = 1;\nawait new Promise(resolve => setTimeout(resolve, 50));\nconsole.log(value);\n",
        "mjs",
    );
    let mut client = runtime.connect();
    let paused = client.attach();
    client.send(json!({"to":"thread","type":"resume"}));
    client.send(json!({"to":paused["frame"]["actor"],"type":"getEnvironment"}));
    let mut rejected = false;
    for _ in 0..3 {
        let packet = client.read();
        if packet["error"] == "noSuchActor" {
            rejected = true;
            break;
        }
    }
    assert!(rejected, "A resumed frame remained accessible");
    runtime.finish();
}

#[test]
fn source_resources_can_be_requested_before_the_target() {
    let mut runtime = Runtime::start("console.log('ordered');\n", "mjs");
    let mut client = runtime.connect();
    client.ok(
        "watcher",
        "watchResources",
        json!({"resourceTypes":["source","thread-state"]}),
    );
    client.ok("watcher", "watchTargets", json!({"targetType":"frame"}));
    client.event("target-available-form");
    let mut source = false;
    loop {
        let packet = client.event("resources-available-array");
        if packet["array"][0][0] == "source" {
            source = true;
        }
        if packet["array"][0][0] == "thread-state" && packet["array"][0][1][0]["state"] == "paused"
        {
            break;
        }
    }
    assert!(
        source,
        "The newly watched target did not replay its sources"
    );
    client.ok("thread", "resume", json!({}));
    assert!(runtime.finish().contains("ordered"));
}

#[test]
fn conditional_exceptions_and_source_blackboxing_are_explicit() {
    let mut runtime = Runtime::start("let value = 1;\nconsole.log(value);\ndebugger;\n", "mjs");
    let mut client = runtime.connect();
    client.attach();
    let sources = client.ok("thread", "sources", json!({}));
    let source = sources["sources"][0].clone();
    client.ok(
        "breakpoints",
        "setBreakpoint",
        json!({"location":{"sourceUrl":source["url"],"line":2},
        "options":{"condition":"(() => { throw new Error('condition failed'); })()"}}),
    );
    client.ok("thread", "resume", json!({}));
    let paused = client.event("paused");
    assert_eq!(paused["why"]["type"], "breakpointConditionThrown");
    assert!(paused["why"]["exception"].is_object());
    client.ok(
        "blackboxing",
        "blackbox",
        json!({"url":source["url"],"range":[]}),
    );
    client.ok("thread", "resume", json!({}));
    runtime.finish();
}

#[test]
fn failed_object_inspection_releases_unreturned_handles() {
    let mut runtime = Runtime::start("console.log('bounded');\n", "mjs");
    let mut client = runtime.connect();
    client.attach();
    let object = client.evaluate("Array.from({ length: 4096 }, () => ({}))", None);
    let response = client.request(
        object["actor"].as_str().unwrap(),
        "prototypeAndProperties",
        json!({}),
    );
    assert_eq!(response["error"], "inspectionError");
    client.ok(object["actor"].as_str().unwrap(), "release", json!({}));
    let object = client.evaluate("({ recovered: true })", None);
    let properties = client.ok(
        object["actor"].as_str().unwrap(),
        "prototypeAndProperties",
        json!({}),
    );
    assert_eq!(properties["ownProperties"]["recovered"]["value"], true);
    client.ok("thread", "resume", json!({}));
    runtime.finish();
}

#[test]
fn evaluated_scripts_have_distinct_source_actors_and_breakpoints() {
    let source = r#"const generated = new Function('value', 'return value + 1;');
const other = new Function('value', 'return value + 2;');
generated(0);
other(0);
debugger;
other(40);
console.log(generated(41));
"#;
    let mut runtime = Runtime::start(source, "mjs");
    let mut client = runtime.connect();
    client.attach();
    client.ok("thread", "resume", json!({}));
    client.event("paused");
    let sources = client.ok("thread", "sources", json!({}));
    let mut generated = None;
    for source in sources["sources"].as_array().unwrap() {
        if !source["url"]
            .as_str()
            .is_some_and(|url| url.starts_with("tuki-debugger:"))
        {
            continue;
        }
        let content = client.ok(source["actor"].as_str().unwrap(), "source", json!({}));
        if content["source"]
            .as_str()
            .unwrap()
            .contains("return value + 1")
        {
            generated = Some(source.clone());
            break;
        }
    }
    let generated = generated.expect("The evaluated function source was not discovered");
    let lines = client.ok(
        generated["actor"].as_str().unwrap(),
        "getBreakableLines",
        json!({}),
    );
    let line = lines["lines"].as_array().unwrap().first().unwrap();
    client.ok(
        "breakpoints",
        "setBreakpoint",
        json!({"location":{"sourceId":generated["actor"],"line":line},"options":{}}),
    );
    client.ok("thread", "resume", json!({}));
    let paused = client.event("paused");
    assert_eq!(paused["why"]["type"], "breakpoint");
    assert_eq!(
        client.evaluate("value", paused["frame"]["actor"].as_str()),
        41.0
    );
    client.ok("thread", "resume", json!({}));
    assert!(runtime.finish().contains("42"));
}

#[test]
fn javascript_maps_include_permitted_original_source_and_honor_read_denial() {
    let source = "const answer = 42; console.log(answer);\n//# sourceMappingURL=main.js.map\n";
    let map = r#"{"version":3,"sources":["original.ts"],"names":[],"mappings":"AAAA,mBACA"}"#;
    let original = "const answer: number = 42;\nconsole.log(answer);\n";
    for (arguments, allowed) in [
        (&[][..], true),
        (&["--allow-all", "--deny-read"][..], false),
    ] {
        let mut runtime = Runtime::fixture(
            source,
            "mjs",
            &[("main.js.map", map), ("original.ts", original)],
            arguments,
        );
        let mut client = runtime.connect();
        client.attach();
        let sources = client.ok("thread", "sources", json!({}));
        let source = &sources["sources"][0];
        if allowed {
            let encoded = source["sourceMapURL"]
                .as_str()
                .unwrap()
                .split_once(',')
                .unwrap()
                .1;
            let expression = format!(
                "JSON.parse(Buffer.from('{encoded}', 'base64').toString()).sourcesContent[0]"
            );
            assert_eq!(client.evaluate(&expression, None), original);
            let original_url = client.evaluate(
                &format!("JSON.parse(Buffer.from('{encoded}', 'base64').toString()).sources[0]"),
                None,
            );
            client.ok(
                "breakpoints",
                "setBreakpoint",
                json!({
                    "location":{"sourceUrl":original_url,"line":2},"options":{}
                }),
            );
            client.ok("thread", "resume", json!({}));
            let paused = client.event("paused");
            assert_eq!(paused["why"]["type"], "breakpoint");
            assert_eq!(
                client.evaluate("answer", paused["frame"]["actor"].as_str()),
                42.0
            );
        } else {
            assert!(source["sourceMapURL"].is_null());
        }
        client.ok("thread", "resume", json!({}));
        assert!(runtime.finish().contains("42"));
    }
}
