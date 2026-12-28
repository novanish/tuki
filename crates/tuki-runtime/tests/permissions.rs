use tuki_runtime::{
    builder,
    permissions::{PermissionDescriptor, PermissionKind, PermissionsContainer},
};

#[cfg(feature = "standard")]
#[tokio::test]
async fn internal_console_configuration_does_not_authorize_public_environment_access() {
    let policy = PermissionsContainer::builder()
        .deny(PermissionDescriptor::category(PermissionKind::Env))
        .build();
    let config = tuki_runtime::ProcessConfig {
        env: vec![
            ("HOME".into(), "/protected/home".into()),
            ("FORCE_COLOR".into(), "0".into()),
        ],
        ..Default::default()
    };
    let mut runtime = builder().permissions(policy).state(config).build().unwrap();

    runtime.execute_main(r#"
        import process from 'node:process';
        import { getBuiltinModule } from 'node:process';
        console.log('ordinary output');
        console.error('ordinary error output');
        for (const read of [() => process.env.HOME, () => process.env.FORCE_COLOR]) {
            let denied = false;
            try { read(); } catch (error) { denied = error.code === 'ERR_ACCESS_DENIED'; }
            if (!denied) throw Error('Public environment access bypassed its denial');
        }
        if ('internalEnvironment' in process || 'internalEnvironment' in getBuiltinModule('process')) {
            throw Error('Private environment accessor leaked');
        }
        for (const specifier of ['tuki:node/process-core', 'tuki:node/tty-color', 'tuki:node/environment']) {
            let rejected = false;
            try { await import(specifier); } catch { rejected = true; }
            if (!rejected) throw Error('Private environment module was accessible');
        }
    "#, Some("private-environment.mjs")).await.unwrap();
}

#[cfg(feature = "standard")]
#[tokio::test]
async fn cached_system_information_rechecks_revoked_permissions() {
    let policy = PermissionsContainer::builder()
        .allow(PermissionDescriptor::new(PermissionKind::Sys, "os-release").unwrap())
        .build();
    let mut runtime = builder().permissions(policy).build().unwrap();

    runtime
        .execute_main(
            r#"
        import os from 'node:os';
        import Tuki from 'tuki:runtime';

        if (typeof os.release() !== 'string') throw Error('Missing OS release');
        Tuki.permissions.revokeSync({ name: 'sys', kind: 'os-release' });
        for (const query of [os.release, os.type, os.version, os.machine]) {
            let denied = false;
            try {
                query();
            } catch (error) {
                denied = error.code === 'ERR_ACCESS_DENIED';
            }
            if (!denied) throw Error('Cached OS information bypassed revocation');
        }
    "#,
            Some("system-information.mjs"),
        )
        .await
        .unwrap();
}

#[cfg(feature = "standard")]
#[tokio::test]
async fn external_source_maps_require_live_read_permission() {
    for allowed in [false, true] {
        let fixture = support::Fixture::new();
        fixture.write(
            "dep.mjs",
            "export const value = 42;\n//# sourceMappingURL=secret.map\n",
        );
        let map = fixture.write("secret.map", r#"{"version":3,"sources":["original.ts"],"sourcesContent":["protected source"],"names":[],"mappings":"AAAA"}"#);
        let policy = PermissionsContainer::builder();
        let policy = if allowed {
            policy.allow(
                PermissionDescriptor::new(PermissionKind::Read, map.to_str().unwrap()).unwrap(),
            )
        } else {
            policy
        }
        .build();
        let mut runtime = builder().permissions(policy).build().unwrap();
        let source = format!(
            r#"
            import './dep.mjs';
            import {{ findSourceMap }} from 'node:module';
            import Tuki from 'tuki:runtime';

            const url = new URL('./dep.mjs', import.meta.url).href;
            const map = findSourceMap(url);
            equal(map !== undefined, {allowed});
            Tuki.permissions.revokeSync({{ name: 'read' }});
            equal(findSourceMap(url), undefined);
        "#
        );

        fixture
            .run_entry(&mut runtime, "source-map-permissions.mjs", &source)
            .await
            .unwrap();
    }
}

#[cfg(feature = "standard")]
#[tokio::test]
async fn trusted_environment_reads_do_not_invoke_application_prototypes() {
    let config = tuki_runtime::ProcessConfig {
        env: vec![("FORCE_COLOR".into(), "0".into())],
        ..Default::default()
    };
    let mut runtime = builder()
        .permissions(PermissionsContainer::builder().deny_all().build())
        .state(config)
        .build()
        .unwrap();

    runtime.execute_main(r#"
        const define = Object.defineProperty;
        const prototype = Object.prototype;
        let leaked = false;
        define(prototype, 'TERM', {
            get() {
                leaked = true;
                return this;
            },
            configurable: true,
        });
        try {
            console.log('safe terminal detection');
            process.emitWarning('safe warning configuration');
        } finally {
            delete prototype.TERM;
        }
        if (leaked) throw Error('Private environment invoked an inherited getter');
        const exports = await import('node:process');
        for (const key of ['internalEnvironment', 'consumeInternalEnvironment']) {
            if (key in exports || key in exports.default) throw Error('Private environment export leaked');
        }
    "#, Some("environment-prototypes.mjs")).await.unwrap();
}

#[cfg(feature = "standard")]
#[tokio::test]
async fn permission_metadata_ignores_javascript_stack_configuration() {
    use std::sync::{Arc, Mutex};
    use tuki_runtime::permissions::{PermissionDecision, PermissionPrompter, PermissionRequest};

    struct Capture(Arc<Mutex<Vec<PermissionRequest>>>);
    impl PermissionPrompter for Capture {
        fn prompt(&self, request: &PermissionRequest) -> PermissionDecision {
            self.0.lock().unwrap().push(request.clone());
            PermissionDecision::Allow
        }
    }

    for limit in [0, 1, 3, 10] {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let policy = PermissionsContainer::builder()
            .prompter(Capture(requests.clone()))
            .build();
        let mut runtime = builder()
            .permissions(policy)
            .permission_stack_trace_limit(limit)
            .stack_trace_limit(2)
            .build()
            .unwrap();

        runtime
            .execute_main(
                r#"
            Error.stackTraceLimit = 0;
            Error.prepareStackTrace = () => { throw Error('Untrusted formatter was called'); };
            function recursive(depth) {
                if (depth > 0) return recursive(depth - 1);
                return process.env.PERMISSION_TEST;
            }
            recursive(20);
        "#,
                Some("permission-origin.mjs"),
            )
            .await
            .unwrap();

        let requests = requests.lock().unwrap();
        assert_eq!(requests.len(), 1);
        let request = &requests[0];
        assert_eq!(request.descriptor.kind(), PermissionKind::Env);
        assert_eq!(
            request.descriptor.resource().as_deref(),
            Some("PERMISSION_TEST")
        );
        assert_eq!(request.api_name.as_deref(), Some("process.env"));
        assert!(request.runtime_id.is_some());
        assert_eq!(request.stack.len(), limit);
        for frame in &request.stack {
            assert_eq!(frame.function.as_deref(), Some("recursive"));
            assert!(
                frame
                    .file
                    .as_deref()
                    .unwrap()
                    .contains("permission-origin.mjs")
            );
            assert!(frame.line.is_some());
            assert!(frame.column.is_some());
        }
    }
}

#[tokio::test]
async fn runtime_module_uses_the_hosts_container() {
    let policy = PermissionsContainer::builder()
        .allow(PermissionDescriptor::category(PermissionKind::Read))
        .deny(PermissionDescriptor::category(PermissionKind::Worker))
        .build();
    let mut runtime = builder().permissions(policy).build().unwrap();
    runtime.execute_main(
        r#"
        import Tuki, { permissions } from 'tuki:runtime';
        if (Tuki.permissions !== permissions) throw Error('Different permission objects');
        const status = await permissions.query({ name: 'read' });
        if (status.state !== 'granted') throw Error('Missing grant');
        if (permissions.querySync({ name: 'worker' }).state !== 'denied') throw Error('Missing denial');
        if (permissions.requestSync({ name: 'worker' }).state !== 'denied') throw Error('Unexpected grant');
        if (permissions.revokeSync({ name: 'read' }).state !== 'denied') throw Error('Revoke failed');
        if (status.state !== 'denied') throw Error('Status is stale');
        if ((await permissions.request({ name: 'read' })).state !== 'denied') throw Error('Unexpected async grant');
        "#,
        Some("permission-module.js"),
    ).await.unwrap();
}

#[cfg(feature = "standard")]
#[tokio::test]
async fn module_loading_does_not_require_read_permission() {
    let fixture = support::Fixture::new();
    fixture.write("dep.cjs", "module.exports = 42;");
    fixture.write("dep.mjs", "export default 43;");
    fixture.write("secret.txt", "not readable");
    let policy = PermissionsContainer::builder()
        .deny(PermissionDescriptor::category(PermissionKind::Read))
        .build();
    let mut runtime = builder().permissions(policy).build().unwrap();
    fixture
        .run_entry(
            &mut runtime,
            "main.mjs",
            r#"
        import value from './dep.cjs';
        import { createRequire } from 'node:module';
        import { readFileSync, readFile, open } from 'node:fs';
        import { readFile as readFilePromise } from 'node:fs/promises';
        import Tuki from 'tuki:runtime';
        import process from 'node:process';

        equal(value, 42);
        equal(createRequire(import.meta.url)('./dep.cjs'), 42);
        equal((await import('./dep.mjs')).default, 43);
        equal((await Tuki.permissions.query({ name: 'read' })).state, 'denied');
        equal(process.permission.has('fs.read'), false);
        try {
            readFileSync(new URL('./secret.txt', import.meta.url));
        } catch (error) {
            equal(error.code, 'ERR_ACCESS_DENIED');
            globalThis.readDenied = true;
        }
        assert(globalThis.readDenied);
        const path = new URL('./secret.txt', import.meta.url);
        await new Promise((resolve, reject) => {
            readFile(path, error => {
                try {
                    equal(error.code, 'ERR_ACCESS_DENIED');
                    equal(error.permission, 'FileSystemRead');
                    resolve();
                } catch (error) { reject(error); }
            });
        });
        await new Promise((resolve, reject) => {
            open(path, 'r', error => {
                if (error?.code === 'ERR_ACCESS_DENIED') resolve();
                else reject(Error('Expected callback denial'));
            });
        });
        await readFilePromise(path).then(
            () => { throw Error('Unexpected read permission'); },
            error => equal(error.code, 'ERR_ACCESS_DENIED'),
        );
        "#,
        )
        .await
        .unwrap();
}

#[cfg(feature = "standard")]
mod support;

#[cfg(feature = "standard")]
#[tokio::test]
async fn restricted_environment_cannot_expose_hidden_target_through_proxy_traps() {
    let policy = PermissionsContainer::builder()
        .allow(PermissionDescriptor::new(PermissionKind::Env, "PUBLIC").unwrap())
        .deny(PermissionDescriptor::new(PermissionKind::Env, "SECRET").unwrap())
        .build();
    let mut runtime = builder()
        .state(tuki_runtime::ProcessConfig {
            env: vec![
                ("PUBLIC".into(), "ok".into()),
                ("SECRET".into(), "TUKI_RESTRICTED_ENV_SENTINEL".into()),
            ],
            ..Default::default()
        })
        .permissions(policy)
        .build()
        .unwrap();
    runtime
        .execute_main(
            r#"
        import process from 'node:process';
        import { inspect } from 'node:util';
        if (inspect(process.env, { showProxy: true, showHidden: true }).includes('TUKI_RESTRICTED_ENV_SENTINEL'))
            throw Error('Environment leaked through proxy inspection');
        if (process.env.PUBLIC !== 'ok') throw Error('Public env denied');
        if (Object.keys(process.env).includes('SECRET')) throw Error('Hidden env key exposed');
        Object.prototype.getPrototypeOf = target => target;
        try {
            const prototype = Object.getPrototypeOf(process.env);
            if (Object.hasOwn(prototype, 'SECRET')) throw Error('Raw environment exposed');
        } finally {
            delete Object.prototype.getPrototypeOf;
        }
        "#,
            Some("env-permissions.js"),
        )
        .await
        .unwrap();
}

#[cfg(feature = "standard")]
#[tokio::test]
async fn restricted_descriptor_cannot_mutate_metadata_or_create_ungranted_parents() {
    let fixture = support::Fixture::new();
    fixture.write("data.txt", "safe");
    let policy = PermissionsContainer::builder()
        .allow(
            PermissionDescriptor::new(
                PermissionKind::Read,
                fixture.path("data.txt").to_str().unwrap(),
            )
            .unwrap(),
        )
        .allow(
            PermissionDescriptor::new(
                PermissionKind::Write,
                fixture.path("missing/nested").to_str().unwrap(),
            )
            .unwrap(),
        )
        .build();
    let mut runtime = builder().permissions(policy).build().unwrap();
    fixture.run_entry(&mut runtime, "entry.mjs", r#"
        import { openSync, closeSync, fchmodSync, mkdirSync, readFileSync } from 'node:fs';
        const data = new URL('./data.txt', import.meta.url);
        const fd = openSync(data, 'r');
        try {
            let denied = false;
            try { fchmodSync(fd, 0o777); } catch (error) { denied = error.code === 'ERR_ACCESS_DENIED'; }
            assert(denied, 'Metadata write on read-only descriptor');
        } finally { closeSync(fd); }
        equal(readFileSync(data, 'utf8'), 'safe');
        let denied = false;
        try { mkdirSync(new URL('./missing/nested', import.meta.url), { recursive: true }); }
        catch (error) { denied = error.code === 'ERR_ACCESS_DENIED'; }
        assert(denied, 'Recursive mkdir escaped its write scope');
    "#).await.unwrap();
    assert!(!fixture.path("missing").exists());
}

#[cfg(feature = "standard")]
#[tokio::test]
async fn http2_connection_requires_network_permission() {
    let fixture = support::Fixture::new();
    let mut runtime = builder()
        .permissions(PermissionsContainer::builder().deny_all().build())
        .build()
        .unwrap();
    fixture
        .run_entry(
            &mut runtime,
            "entry.mjs",
            r#"
        import { connect } from 'node:http2';
        await new Promise((resolve, reject) => {
            try {
                const session = connect('http://127.0.0.1:1');
                session.on('error', error => {
                    if (error.code === 'ERR_ACCESS_DENIED') resolve();
                    else reject(error);
                });
                session.on('connect', () => reject(Error('Unexpected connection')));
            } catch (error) {
                if (error.code === 'ERR_ACCESS_DENIED') resolve();
                else reject(error);
            }
        });
    "#,
        )
        .await
        .unwrap();
}

#[cfg(feature = "standard")]
#[tokio::test]
async fn udp_send_accepts_scoped_hostname_and_port() {
    let receiver = std::net::UdpSocket::bind(("127.0.0.1", 0)).unwrap();
    receiver
        .set_read_timeout(Some(std::time::Duration::from_secs(2)))
        .unwrap();
    let port = receiver.local_addr().unwrap().port();
    let policy = PermissionsContainer::builder()
        .allow(
            PermissionDescriptor::new(PermissionKind::NetConnect, &format!("localhost:{port}"))
                .unwrap(),
        )
        .build();
    let fixture = support::Fixture::new();
    let mut runtime = builder().permissions(policy).build().unwrap();
    fixture
        .run_entry(
            &mut runtime,
            "entry.mjs",
            &format!(
                r#"
        import {{ createSocket }} from 'node:dgram';
        const socket = createSocket('udp4');
        await new Promise((resolve, reject) => {{
            socket.send('ok', {port}, 'localhost', error => error ? reject(error) : resolve());
        }});
        await new Promise(resolve => socket.close(resolve));
    "#
            ),
        )
        .await
        .unwrap();
    let mut data = [0; 8];
    assert_eq!(receiver.recv_from(&mut data).unwrap().0, 2);
    assert_eq!(&data[..2], b"ok");
}

#[cfg(feature = "standard")]
#[tokio::test]
async fn connect_only_runtime_can_fetch_but_cannot_listen() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let host = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut request = [0; 2048];
        assert!(socket.read(&mut request).await.unwrap() > 0);
        socket
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
            .await
            .unwrap();
        drop(socket);
        let (mut socket, _) = listener.accept().await.unwrap();
        socket.write_all(b"tcp").await.unwrap();
    });
    let policy = PermissionsContainer::builder()
        .allow(PermissionDescriptor::new(PermissionKind::NetConnect, &format!(":{port}")).unwrap())
        .deny(PermissionDescriptor::category(PermissionKind::NetListen))
        .build();
    let mut runtime = builder().permissions(policy).build().unwrap();
    support::Fixture::new().run_entry(&mut runtime, "entry.mjs", &format!(r#"
        import {{ serve }} from 'tuki:http';
        import {{ createServer, createConnection, BlockList }} from 'node:net';
        import {{ createSocket }} from 'node:dgram';
        import Tuki from 'tuki:runtime';
        equal(Tuki.permissions.querySync({{ name: 'net-connect', host: '127.0.0.1:{port}' }}).state, 'granted');
        equal(Tuki.permissions.querySync({{ name: 'net-listen' }}).state, 'denied');
        equal(await (await fetch('http://127.0.0.1:{port}')).text(), 'ok');
        await new Promise((resolve, reject) => {{
            const socket = createConnection({{ host: 'localhost', port: {port}, family: 4, blockList: new BlockList() }});
            let data = '';
            socket.on('data', chunk => {{ data += chunk.toString(); }});
            socket.on('error', reject);
            socket.on('end', () => {{ equal(data, 'tcp'); resolve(); }});
        }});
        let denied = false;
        try {{ serve({{ hostname: '127.0.0.1', port: 0, fetch: () => new Response('bad') }}); }}
        catch (error) {{ denied = error.code === 'ERR_ACCESS_DENIED'; }}
        assert(denied, 'connect-only runtime started a server');
        await new Promise((resolve, reject) => {{
            const server = createServer();
            server.once('error', error => error.code === 'ERR_ACCESS_DENIED' ? resolve() : reject(error));
            server.listen(0, '127.0.0.1', () => {{ server.close(); reject(Error('TCP listen was allowed')); }});
        }});
        await new Promise((resolve, reject) => {{
            const socket = createSocket('udp4');
            socket.once('error', error => {{
                socket.close();
                if (error.code === 'ERR_ACCESS_DENIED') resolve();
                else reject(error);
            }});
            socket.bind(0, '127.0.0.1', () => {{ socket.close(); reject(Error('UDP bind was allowed')); }});
        }});
    "#)).await.unwrap();
    host.await.unwrap();
}

#[cfg(feature = "standard")]
#[tokio::test]
async fn listen_only_runtime_can_respond_but_cannot_fetch() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let reservation = std::net::TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let port = reservation.local_addr().unwrap().port();
    drop(reservation);
    let host = tokio::spawn(async move {
        let mut socket = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                if let Ok(socket) = tokio::net::TcpStream::connect(("127.0.0.1", port)).await {
                    break socket;
                }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        socket
            .write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut response = Vec::new();
        socket.read_to_end(&mut response).await.unwrap();
        assert!(String::from_utf8_lossy(&response).contains("listen only"));
    });
    let policy = PermissionsContainer::builder()
        .allow(PermissionDescriptor::new(PermissionKind::NetListen, &format!(":{port}")).unwrap())
        .deny(PermissionDescriptor::category(PermissionKind::NetConnect))
        .build();
    let mut runtime = builder().permissions(policy).build().unwrap();
    support::Fixture::new()
        .run_entry(
            &mut runtime,
            "entry.mjs",
            &format!(
                r#"
        import {{ serve }} from 'tuki:http';
        import {{ lookup }} from 'node:dns/promises';
        import Tuki from 'tuki:runtime';
        const status = Tuki.permissions.querySync({{ name: 'net', host: '127.0.0.1:{port}' }});
        assert(status.state !== 'granted' || status.partial);
        let denied = false;
        try {{ await fetch('http://127.0.0.1:1'); }}
        catch (error) {{ denied = error.cause?.code === 'ERR_ACCESS_DENIED'; }}
        assert(denied, 'listen-only fetch succeeded');
        denied = false;
        try {{ await lookup('localhost'); }}
        catch (error) {{ denied = error.code === 'ERR_ACCESS_DENIED'; }}
        assert(denied, 'listen-only DNS lookup succeeded');
        denied = false;
        try {{ new WebSocket('ws://127.0.0.1:1'); }}
        catch (error) {{ denied = error.code === 'ERR_ACCESS_DENIED'; }}
        assert(denied, 'listen-only WebSocket succeeded');
        const server = serve({{ hostname: '127.0.0.1', port: {port}, fetch() {{
            setTimeout(() => server.stop(), 25);
            return new Response('listen only');
        }} }});
    "#
            ),
        )
        .await
        .unwrap();
    host.await.unwrap();
}

#[cfg(feature = "standard")]
#[tokio::test]
async fn implicit_udp_client_receives_only_contacted_peers() {
    let receiver = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let rogue = tokio::net::UdpSocket::bind(("127.0.0.1", 0)).await.unwrap();
    let port = receiver.local_addr().unwrap().port();
    let host = tokio::spawn(async move {
        let mut bytes = [0; 16];
        let (_, peer) = receiver.recv_from(&mut bytes).await.unwrap();
        rogue.send_to(b"unsolicited", peer).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        receiver.send_to(b"reply", peer).await.unwrap();
    });
    let policy = PermissionsContainer::builder()
        .allow(
            PermissionDescriptor::new(PermissionKind::NetConnect, &format!("127.0.0.1:{port}"))
                .unwrap(),
        )
        .deny(PermissionDescriptor::category(PermissionKind::NetListen))
        .build();
    let mut runtime = builder().permissions(policy).build().unwrap();
    support::Fixture::new().run_entry(&mut runtime, "entry.mjs", &format!(r#"
        import {{ createSocket }} from 'node:dgram';
        const socket = createSocket('udp4');
        try {{
            const reply = new Promise((resolve, reject) => {{
                const timer = setTimeout(() => reject(Error('No reply')), 3000);
                socket.once('error', error => {{ clearTimeout(timer); reject(error); }});
                socket.once('message', data => {{ clearTimeout(timer); resolve(data.toString()); }});
                socket.send('request', {port}, '127.0.0.1', error => {{
                    if (error) {{ clearTimeout(timer); reject(error); }}
                }});
            }});
            equal(await reply, 'reply');
        }} finally {{ socket.close(); }}
    "#)).await.unwrap();
    host.await.unwrap();
}

#[cfg(feature = "standard")]
#[tokio::test]
async fn fetch_redirect_does_not_expand_outbound_grant() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let source = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let destination = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .unwrap();
    let source_port = source.local_addr().unwrap().port();
    let destination_port = destination.local_addr().unwrap().port();
    let host = tokio::spawn(async move {
        let (mut socket, _) = source.accept().await.unwrap();
        let mut request = [0; 1024];
        assert!(socket.read(&mut request).await.unwrap() > 0);
        socket.write_all(format!(
            "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:{destination_port}/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        ).as_bytes()).await.unwrap();
        drop(socket);
        // If the redirect bypasses the policy, answer so the script fails rather than hangs.
        if let Ok(Ok((mut socket, _))) =
            tokio::time::timeout(std::time::Duration::from_millis(500), destination.accept()).await
        {
            let _ = socket
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            panic!("redirect reached the denied destination");
        }
    });
    let policy = PermissionsContainer::builder()
        .allow(
            PermissionDescriptor::new(
                PermissionKind::NetConnect,
                &format!("127.0.0.1:{source_port}"),
            )
            .unwrap(),
        )
        .deny(
            PermissionDescriptor::new(PermissionKind::NetConnect, &format!(":{destination_port}"))
                .unwrap(),
        )
        .build();
    let mut runtime = builder().permissions(policy).build().unwrap();
    support::Fixture::new()
        .run_entry(
            &mut runtime,
            "entry.mjs",
            &format!(
                r#"
        let denied = false;
        try {{ await fetch('http://127.0.0.1:{source_port}'); }}
        catch (error) {{ denied = String(error.cause).includes('net-connect'); }}
        assert(denied, 'redirect did not report network denial');
    "#
            ),
        )
        .await
        .unwrap();
    host.await.unwrap();
}

#[cfg(feature = "standard")]
#[tokio::test]
async fn sqlite_guards_open_and_reopen_even_for_memory_databases() {
    let fixture = support::Fixture::new();
    for kind in [PermissionKind::Read, PermissionKind::Write] {
        let policy = PermissionsContainer::builder()
            .allow_all()
            .deny(PermissionDescriptor::category(kind))
            .build();
        let mut runtime = builder().permissions(policy).build().unwrap();
        fixture
            .run_entry(
                &mut runtime,
                "sqlite-open.mjs",
                r#"
            import strict from 'node:assert/strict';
            import { DatabaseSync } from 'node:sqlite';
            strict.throws(() => new DatabaseSync(':memory:'), { code: 'ERR_ACCESS_DENIED' });
            const db = new DatabaseSync(':memory:', { open: false });
            equal(db.isOpen, false);
            strict.throws(() => db.open(), { code: 'ERR_ACCESS_DENIED' });
            equal(db.isOpen, false);
        "#,
            )
            .await
            .unwrap();
    }
    let policy = PermissionsContainer::builder()
        .allow(
            PermissionDescriptor::new(PermissionKind::Read, fixture.path("").to_str().unwrap())
                .unwrap(),
        )
        .allow(
            PermissionDescriptor::new(PermissionKind::Write, fixture.path("").to_str().unwrap())
                .unwrap(),
        )
        .build();
    let mut runtime = builder().permissions(policy).build().unwrap();
    fixture
        .run_entry(
            &mut runtime,
            "sqlite-scoped.mjs",
            r#"
        import strict from 'node:assert/strict';
        import { DatabaseSync } from 'node:sqlite';
        import { fileURLToPath } from 'node:url';
        strict.throws(
            () => new DatabaseSync(fileURLToPath(new URL('./database.db', import.meta.url))),
            { code: 'ERR_ACCESS_DENIED' },
        );
    "#,
        )
        .await
        .unwrap();
    assert!(!fixture.path("database.db").exists());
}

#[cfg(feature = "standard")]
#[tokio::test]
async fn sqlite_rechecks_connection_statements_and_iterators() {
    let policy = PermissionsContainer::builder()
        .allow(PermissionDescriptor::category(PermissionKind::Read))
        .allow(PermissionDescriptor::category(PermissionKind::Write))
        .deny(PermissionDescriptor::category(PermissionKind::Ffi))
        .build();
    let mut runtime = builder().permissions(policy).build().unwrap();
    support::Fixture::new().run_entry(&mut runtime, "sqlite-revoke.mjs", r#"
        import strict from 'node:assert/strict';
        import { DatabaseSync } from 'node:sqlite';
        import Tuki from 'tuki:runtime';
        strict.throws(() => new DatabaseSync(':memory:', { allowExtension: true }), { code: 'ERR_ACCESS_DENIED' });
        const db = new DatabaseSync(':memory:');
        db.exec('CREATE TABLE entries (value); INSERT INTO entries VALUES (1), (2)');
        const statement = db.prepare('SELECT value FROM entries');
        equal(statement.get().value, 1);
        const iterator = statement.iterate();
        equal(iterator.next().value.value, 1);
        const unused = db.prepare('SELECT 1');
        Tuki.permissions.revokeSync({ name: 'read' });
        for (const call of [
            () => db.exec('SELECT 1'),
            () => db.prepare('SELECT 1'),
            () => unused.get(),
            () => iterator.next(),
        ]) strict.throws(call, { code: 'ERR_ACCESS_DENIED' });
        // Cleanup is not a new grant.
        iterator.return();
        statement.close();
        unused.close();
        db.close();
        strict.throws(() => db.open(), { code: 'ERR_ACCESS_DENIED' });
    "#).await.unwrap();
}

#[cfg(feature = "standard")]
#[tokio::test]
async fn ffi_rechecks_unresolved_library_handles_and_keeps_cleanup_available() {
    let policy = PermissionsContainer::builder()
        .allow(PermissionDescriptor::category(PermissionKind::Ffi))
        .build();
    let mut runtime = builder().permissions(policy).build().unwrap();
    let path = if cfg!(windows) {
        "'msvcrt.dll'"
    } else {
        "null"
    };
    let script = r#"
        import strict from 'node:assert/strict';
        import { DynamicLibrary, getRawPointer } from 'node:ffi';
        import Tuki from 'tuki:runtime';
        const lib = new DynamicLibrary(__PATH__);
        const abs = lib.getFunction('abs', { arguments: ['i32'], return: 'i32' });
        equal(abs(-42), 42);
        Tuki.permissions.revokeSync({ name: 'ffi' });
        for (const call of [
            () => new DynamicLibrary(__PATH__),
            () => lib.getSymbol('strlen'),
            () => lib.getFunction('labs', { arguments: ['i32'], return: 'i32' }),
            () => abs(-42),
            () => getRawPointer(new Uint8Array(1)),
        ]) strict.throws(call, { code: 'ERR_ACCESS_DENIED' });
        lib.close();
    "#
    .replace("__PATH__", path);
    support::Fixture::new()
        .run_entry(&mut runtime, "ffi-revoke.mjs", &script)
        .await
        .unwrap();
}

#[cfg(all(feature = "standard", target_os = "linux", target_env = "gnu"))]
#[tokio::test]
async fn scoped_ffi_library_can_be_used_without_category_wide_access() {
    // The executable already links glibc. Use its actual absolute path instead
    // of assuming a distro-specific library directory.
    let maps = std::fs::read_to_string("/proc/self/maps").unwrap();
    let library = maps
        .lines()
        .filter_map(|line| line.split_whitespace().nth(5))
        .find(|path| path.starts_with('/') && path.ends_with("/libc.so.6"))
        .expect("glibc mapped in current process");
    let policy = PermissionsContainer::builder()
        .allow(PermissionDescriptor::new(PermissionKind::Ffi, library).unwrap())
        .build();
    let mut runtime = builder().permissions(policy).build().unwrap();
    let script = r#"
        import strict from 'node:assert/strict';
        import { DynamicLibrary, getRawPointer } from 'node:ffi';
        import Tuki from 'tuki:runtime';
        const path = __PATH__;
        const lib = new DynamicLibrary(path);
        const abs = lib.getFunction('abs', { arguments: ['i32'], return: 'i32' });
        equal(abs(-9), 9);
        strict.throws(() => new DynamicLibrary(null), { code: 'ERR_ACCESS_DENIED' });
        strict.throws(() => getRawPointer(new Uint8Array(1)), { code: 'ERR_ACCESS_DENIED' });
        Tuki.permissions.revokeSync({ name: 'ffi', path });
        strict.throws(() => abs(-9), { code: 'ERR_ACCESS_DENIED' });
        lib.close();
    "#
    .replace("__PATH__", &format!("{library:?}"));
    support::Fixture::new()
        .run_entry(&mut runtime, "ffi-scoped.mjs", &script)
        .await
        .unwrap();
}

#[cfg(feature = "standard")]
#[tokio::test]
async fn wasi_checks_host_signals_and_new_path_access_after_revocation() {
    let fixture = support::Fixture::new();
    fixture.write("existing.txt", "data");
    let policy = PermissionsContainer::builder()
        .allow(PermissionDescriptor::category(PermissionKind::Read))
        .allow(PermissionDescriptor::category(PermissionKind::Write))
        .deny(PermissionDescriptor::new(PermissionKind::Sys, "kill").unwrap())
        .build();
    let mut runtime = builder().permissions(policy).build().unwrap();
    fixture
        .run_entry(
            &mut runtime,
            "wasi-permissions.mjs",
            r#"
        import strict from 'node:assert/strict';
        import { WASI } from 'node:wasi';
        import { fileURLToPath } from 'node:url';
        import Tuki from 'tuki:runtime';
        const dir = fileURLToPath(new URL('.', import.meta.url));
        const wasi = new WASI({ version: 'preview1', preopens: { '/data': dir } });
        const memory = new WebAssembly.Memory({ initial: 1 });
        wasi.initialize({ exports: { memory } });
        const ops = wasi.wasiImport;
        new Uint8Array(memory.buffer).set(new TextEncoder().encode('existing.txt'), 0);
        // Open a file with FD_READ, close it, then revoke read access.
        equal(ops.path_open(3, 0, 0, 12, 0, 2n, 0n, 0, 64), 0);
        const fd = new DataView(memory.buffer).getUint32(64, true);
        equal(ops.fd_close(fd), 0);
        // Signal zero is deliberately harmless even if a regression bypasses the check.
        strict.throws(() => ops.proc_raise(0), { code: 'ERR_ACCESS_DENIED' });
        Tuki.permissions.revokeSync({ name: 'read' });
        equal(ops.path_open(3, 0, 0, 12, 0, 2n, 0n, 0, 64), 76);
        equal(ops.path_filestat_get(3, 0, 0, 12, 128), 76);
        equal(ops.fd_readdir(3, 256, 128, 0n, 64), 76);
        new Uint8Array(memory.buffer).set(new TextEncoder().encode('created'), 0);
        equal(ops.path_create_directory(3, 0, 7), 76);
        equal(ops.fd_close(3), 0);
        strict.throws(() => new WASI({ version: 'preview1', preopens: { '/data': dir } }),
            { code: 'ERR_ACCESS_DENIED' });
    "#,
        )
        .await
        .unwrap();
    assert!(!fixture.path("created").exists());
}

#[cfg(feature = "standard")]
#[tokio::test]
async fn wasi_does_not_widen_read_only_descriptor_rights() {
    let fixture = support::Fixture::new();
    let path = fixture.write("read-only.txt", "data");
    let before = std::fs::metadata(&path).unwrap().modified().unwrap();
    let policy = PermissionsContainer::builder()
        .allow(PermissionDescriptor::new(PermissionKind::Read, path.to_str().unwrap()).unwrap())
        .deny(PermissionDescriptor::category(PermissionKind::Write))
        .build();
    let mut runtime = builder().permissions(policy).build().unwrap();
    fixture
        .run_entry(
            &mut runtime,
            "wasi-descriptors.mjs",
            r#"
        import { WASI } from 'node:wasi';
        import { openSync, closeSync } from 'node:fs';
        const fd = openSync(new URL('./read-only.txt', import.meta.url), 'r');
        const wasi = new WASI({ version: 'preview1', stdin: fd });
        const memory = new WebAssembly.Memory({ initial: 1 });
        wasi.initialize({ exports: { memory } });
        const ops = wasi.wasiImport;
        equal(ops.fd_fdstat_get(0, 0), 0);
        const rights = new DataView(memory.buffer).getBigUint64(8, true);
        assert((rights & 2n) !== 0n);
        equal(rights & (64n | (1n << 22n) | (1n << 23n)), 0n);
        equal(ops.fd_filestat_set_times(0, 0n, 0n, 4), 76);
        equal(ops.fd_filestat_set_size(0, 0n), 76);
        equal(ops.fd_close(0), 0);
        closeSync(fd);
    "#,
        )
        .await
        .unwrap();
    assert_eq!(
        std::fs::metadata(&path).unwrap().modified().unwrap(),
        before
    );
    assert_eq!(std::fs::read_to_string(path).unwrap(), "data");
}

#[cfg(all(feature = "standard", unix))]
#[tokio::test]
async fn privileged_path_acquisition_rechecks_target_after_host_prompt() {
    use std::{os::unix::fs::symlink, path::PathBuf};
    use tuki_runtime::permissions::{PermissionDecision, PermissionPrompter, PermissionRequest};
    struct Retarget {
        link: PathBuf,
        target: PathBuf,
    }
    impl PermissionPrompter for Retarget {
        fn prompt(&self, _: &PermissionRequest) -> PermissionDecision {
            std::fs::remove_file(&self.link).unwrap();
            symlink(&self.target, &self.link).unwrap();
            PermissionDecision::Allow
        }
    }
    let fixture = support::Fixture::new();
    let allowed = fixture.write("allowed", "placeholder");
    let other = fixture.write("other", "placeholder");
    let link = fixture.path("link.node");
    for (kind, code) in [
        (PermissionKind::Ffi, "new DynamicLibrary(path)"),
        (
            PermissionKind::Addons,
            "process.dlopen({ exports: {} }, path)",
        ),
        (
            PermissionKind::Run,
            "(() => { const result = spawnSync(path); if (result.error) throw result.error; })()",
        ),
    ] {
        if link.exists() {
            std::fs::remove_file(&link).unwrap();
        }
        symlink(&allowed, &link).unwrap();
        let policy = PermissionsContainer::builder()
            .deny(PermissionDescriptor::new(kind, other.to_str().unwrap()).unwrap())
            .prompter(Retarget {
                link: link.clone(),
                target: other.clone(),
            })
            .build();
        let mut runtime = builder().permissions(policy).build().unwrap();
        let script = format!(
            r#"
            import strict from 'node:assert/strict';
            import {{ DynamicLibrary }} from 'node:ffi';
            import {{ spawnSync }} from 'node:child_process';
            import process from 'node:process';
            const path = {:?};
            strict.throws(() => {{ {code}; }}, {{ code: 'ERR_ACCESS_DENIED' }});
        "#,
            link.to_str().unwrap()
        );
        fixture
            .run_entry(&mut runtime, "retarget.mjs", &script)
            .await
            .unwrap();
    }
}

#[cfg(feature = "standard")]
#[tokio::test]
async fn denied_ipc_child_reports_run_denial() {
    let policy = PermissionsContainer::builder().deny_all().build();
    let mut runtime = builder().permissions(policy).build().unwrap();
    support::Fixture::new().run_entry(&mut runtime, "ipc-denied.mjs", r#"
        import { spawn } from 'node:child_process';
        const child = spawn('not-a-granted-command', [], { stdio: ['ignore', 'ignore', 'ignore', 'ipc'] });
        await new Promise((resolve, reject) => {
            child.once('spawn', () => reject(new Error('Unexpected child spawn')));
            child.once('error', error => {
                try { equal(error.code, 'ERR_ACCESS_DENIED'); resolve(); }
                catch (error) { reject(error); }
            });
        });
    "#).await.unwrap();
}

#[cfg(all(feature = "standard", unix))]
#[tokio::test]
async fn stdio_cannot_access_arbitrary_host_descriptors() {
    use std::os::fd::AsRawFd;
    let fixture = support::Fixture::new();
    let path = fixture.write("host-secret.txt", "host data");
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    let fd = file.as_raw_fd();
    assert!(fd > 2);
    let policy = PermissionsContainer::builder().deny_all().build();
    let mut runtime = builder().permissions(policy).build().unwrap();
    let script = format!(
        r#"
        import strict from 'node:assert/strict';
        import process from 'node:process';
        import {{ isatty }} from 'node:tty';
        const fd = {fd};
        // The standard stream constructors are reachable through their
        // instances, even when their internal modules are not importable.
        const Stdin = process.stdin.isTTY ? Object.getPrototypeOf(process.stdin.constructor) : process.stdin.constructor;
        const Output = process.stdout.isTTY ? Object.getPrototypeOf(process.stdout.constructor) : process.stdout.constructor;
        const input = new Stdin(fd);
        strict.throws(() => input._read(64), {{ code: 'ERR_ACCESS_DENIED' }});
        const output = new Output(fd);
        output._write(new Uint8Array([0]), 'buffer', error => {{
            equal(error.code, 'ERR_ACCESS_DENIED');
        }});
        equal(isatty(fd), false);
    "#
    );
    fixture
        .run_entry(&mut runtime, "stdio-permissions.mjs", &script)
        .await
        .unwrap();
    assert_eq!(std::fs::read_to_string(path).unwrap(), "host data");
}

#[cfg(all(feature = "standard", unix))]
#[tokio::test]
async fn filesystem_entry_operations_authorize_the_link_not_its_target() {
    use std::{fs, os::unix::fs::symlink};

    let fixture = support::Fixture::new();
    fixture.write("allowed/file", "allowed");
    fixture.write("outside/file", "outside");
    fixture.write("allowed/source", "source");
    fixture.write("outside/dir/keep", "keep");
    symlink("../allowed/file", fixture.path("outside/link")).unwrap();
    symlink("../outside/file", fixture.path("allowed/link")).unwrap();
    symlink("../outside/file", fixture.path("allowed/move")).unwrap();
    symlink("../outside/file", fixture.path("allowed/remove")).unwrap();
    symlink("missing", fixture.path("allowed/dangling")).unwrap();
    symlink("/dev/null", fixture.path("allowed/device-link")).unwrap();
    symlink("outside", fixture.path("alias")).unwrap();
    symlink("allowed", fixture.path("allowed-alias")).unwrap();
    symlink("../outside/dir", fixture.path("allowed/dir-link")).unwrap();
    symlink("../allowed", fixture.path("outside/dir-link")).unwrap();

    let mut policy = PermissionsContainer::builder();
    for kind in [PermissionKind::Read, PermissionKind::Write] {
        policy = policy.allow(
            PermissionDescriptor::new(kind, fixture.path("allowed").to_str().unwrap()).unwrap(),
        );
    }
    let mut runtime = builder().permissions(policy.build()).build().unwrap();
    fixture.run_entry(&mut runtime, "entry.mjs", r#"
        import * as fs from 'node:fs';
        import * as fsp from 'node:fs/promises';
        import process from 'node:process';
        import { fileURLToPath } from 'node:url';

        const path = name => fileURLToPath(new URL(name, import.meta.url));
        const outside = path('outside/link');
        const inside = path('allowed/link');
        function denied(operation, message) {
            try { operation(); } catch (error) {
                if (error.code === 'ERR_ACCESS_DENIED') return;
                throw error;
            }
            throw Error('Unexpected permission: ' + message);
        }
        async function deniedAsync(operation, message) {
            try { await operation(); } catch (error) {
                if (error.code === 'ERR_ACCESS_DENIED') return;
                throw error;
            }
            throw Error('Unexpected permission: ' + message);
        }
        equal(fs.readFileSync(outside, 'utf8'), 'allowed');
        denied(() => fs.readFileSync(inside), 'follow inside link');
        denied(() => fs.statSync(inside), 'stat inside link');
        denied(() => fs.chmodSync(inside, 0o600), 'chmod inside link');
        denied(() => fs.utimesSync(inside, 1, 1), 'utimes inside link');

        assert(fs.lstatSync(inside).isSymbolicLink());
        equal(fs.readlinkSync(inside), '../outside/file');
        assert((await fsp.lstat(inside)).isSymbolicLink());
        equal(await fsp.readlink(inside), '../outside/file');
        fs.lutimesSync(inside, 1, 2);
        await fsp.lutimes(inside, 3, 4);
        if (process.platform === 'darwin') {
            denied(() => fs.lchmodSync(outside, 0o700), 'lchmod outside link');
            fs.lchmodSync(inside, 0o700);
        }
        fs.lchownSync(inside, -1, -1);
        await fsp.lchown(inside, -1, -1);
        assert(fs.lstatSync(path('allowed/dangling')).isSymbolicLink());
        equal(fs.readlinkSync(path('allowed/dangling')), 'missing');
        fs.unlinkSync(path('allowed/dangling'));
        // An entry-only open must not inspect the denied target to classify it
        // as a device. The OS should report its normal no-follow/exclusive error.
        for (const flags of [fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW, 'wx']) {
            let error;
            try { fs.closeSync(fs.openSync(path('allowed/device-link'), flags)); }
            catch (failure) { error = failure; }
            assert(error !== undefined && error.code !== 'ERR_ACCESS_DENIED');
        }


        for (const [name, operation] of [
            ['lstat', () => fs.lstatSync(outside)],
            ['readlink', () => fs.readlinkSync(outside)],
            ['unlink', () => fs.unlinkSync(outside)],
            ['rm', () => fs.rmSync(outside, { force: true, recursive: true })],
            ['rename source', () => fs.renameSync(outside, path('allowed/moved'))],
            ['rename destination', () => fs.renameSync(path('allowed/source'), outside)],
            ['link source', () => fs.linkSync(outside, path('allowed/hard-outside'))],
            ['link destination', () => fs.linkSync(path('allowed/source'), outside)],
            ['symlink destination', () => fs.symlinkSync('file', outside)],
            ['lutimes', () => fs.lutimesSync(outside, 1, 2)],
            ['lchown', () => fs.lchownSync(outside, -1, -1)],
            ['intermediate symlink', () => fs.unlinkSync(path('alias/link'))],
            ['trailing slash', () => fs.lstatSync(path('allowed/dir-link') + '/')],
            ['trailing dot', () => fs.lstatSync(path('allowed/dir-link') + '/.')],
            ['outside directory link', () => fs.rmSync(path('outside/dir-link'), { recursive: true })],
            ['mkdtemp through directory symlink', () => fs.mkdtempSync(path('allowed/dir-link') + '/')],
            ['outside exclusive copy', () => fs.copyFileSync(path('allowed/source'), outside, fs.constants.COPYFILE_EXCL)],
            ['outside exclusive open', () => fs.openSync(outside, 'wx')],
            ['outside nofollow open', () => fs.openSync(outside, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW)],
        ]) denied(operation, name);

        await deniedAsync(() => fsp.unlink(outside), 'async unlink');
        await deniedAsync(() => fsp.rename(path('allowed/source'), outside), 'async rename destination');
        await deniedAsync(() => fsp.rename(outside, path('allowed/moved')), 'async rename source');
        await deniedAsync(() => fsp.link(outside, path('allowed/hard-outside')), 'async hard link');
        await deniedAsync(() => fsp.lstat(outside), 'async lstat');
        await deniedAsync(() => fsp.readlink(outside), 'async readlink');
        await deniedAsync(() => fsp.rm(outside), 'async rm');
        await deniedAsync(() => fsp.lutimes(outside, 1, 2), 'async lutimes');
        await new Promise((resolve, reject) => fs.unlink(outside, error => {
            if (error?.code === 'ERR_ACCESS_DENIED') resolve();
            else reject(Error('Expected callback denial'));
        }));

        const temp = fs.mkdtempSync(path('allowed-alias') + '/');
        fs.rmdirSync(temp);
        fs.linkSync(path('allowed/source'), path('allowed/hard-file'));
        equal(fs.readFileSync(path('allowed/hard-file'), 'utf8'), 'source');
        if (process.platform === 'linux') {
            await fsp.link(inside, path('allowed/hard-link'));
            assert(fs.lstatSync(path('allowed/hard-link')).isSymbolicLink());
            equal(fs.readlinkSync(path('allowed/hard-link')), '../outside/file');
            await fsp.unlink(path('allowed/hard-link'));
        } else {
            await deniedAsync(() => fsp.link(inside, path('allowed/hard-link')), 'hard link follows source');
        }
        await fsp.rename(path('allowed/move'), path('allowed/moved'));
        assert(fs.lstatSync(path('allowed/moved')).isSymbolicLink());
        fs.renameSync(path('allowed/source'), path('allowed/moved'));
        equal(fs.readFileSync(path('allowed/moved'), 'utf8'), 'source');
        await fsp.rm(path('allowed/remove'), { recursive: true });
        fs.rmSync(path('allowed/dir-link'), { recursive: true });
        fs.unlinkSync(path('allowed-alias/link'));
        equal(fs.readFileSync(outside, 'utf8'), 'allowed');
    "#).await.unwrap();

    assert!(
        fs::symlink_metadata(fixture.path("outside/link"))
            .unwrap()
            .is_symlink()
    );
    assert!(
        fs::symlink_metadata(fixture.path("outside/dir-link"))
            .unwrap()
            .is_symlink()
    );
    assert_eq!(
        fs::read_to_string(fixture.path("outside/file")).unwrap(),
        "outside"
    );
    assert_eq!(
        fs::read_to_string(fixture.path("outside/dir/keep")).unwrap(),
        "keep"
    );
    for name in [
        "link",
        "hard-link",
        "remove",
        "dir-link",
        "dangling",
        "move",
    ] {
        assert!(
            fs::symlink_metadata(fixture.path(&format!("allowed/{name}"))).is_err(),
            "{name}"
        );
    }
}

#[cfg(all(feature = "standard", unix))]
#[tokio::test]
async fn explicit_entry_denials_survive_parent_aliases_and_block_recursive_removal() {
    use std::{fs, os::unix::fs::symlink};

    let fixture = support::Fixture::new();
    fixture.write("allowed/target", "target");
    fs::create_dir(fixture.path("allowed/tree")).unwrap();
    symlink("../target", fixture.path("allowed/tree/secret")).unwrap();
    symlink("missing", fixture.path("allowed/tree/dangling")).unwrap();
    symlink("allowed/tree", fixture.path("alias")).unwrap();

    let policy = PermissionsContainer::builder()
        .allow_all()
        .deny(
            PermissionDescriptor::new_denial(
                PermissionKind::Write,
                fixture.path("allowed/tree/secret").to_str().unwrap(),
            )
            .unwrap(),
        )
        .deny(
            PermissionDescriptor::new_denial(
                PermissionKind::Write,
                fixture.path("allowed/tree/dangling").to_str().unwrap(),
            )
            .unwrap(),
        )
        .build();
    let mut runtime = builder().permissions(policy).build().unwrap();
    fixture
        .run_entry(
            &mut runtime,
            "entry.mjs",
            r#"
        import * as fs from 'node:fs';
        import * as promises from 'node:fs/promises';
        import { fileURLToPath } from 'node:url';
        const path = name => fileURLToPath(new URL(name, import.meta.url));
        for (const operation of [
            () => fs.unlinkSync(path('alias/secret')),
            () => fs.unlinkSync(path('alias/dangling')),
            () => fs.renameSync(path('alias/secret'), path('allowed/moved')),
            () => fs.linkSync(path('alias/secret'), path('allowed/hard-link')),
            () => fs.rmSync(path('allowed/tree'), { recursive: true }),
            () => fs.renameSync(path('allowed/tree'), path('allowed/moved')),
        ]) {
            let denied = false;
            try { operation(); } catch (error) { denied = error.code === 'ERR_ACCESS_DENIED'; }
            assert(denied);
        }
        await promises.unlink(path('alias/secret')).then(
            () => { throw Error('Unexpected permission'); },
            error => equal(error.code, 'ERR_ACCESS_DENIED'),
        );
    "#,
        )
        .await
        .unwrap();
    assert!(
        fs::symlink_metadata(fixture.path("allowed/tree/secret"))
            .unwrap()
            .is_symlink()
    );
    assert!(
        fs::symlink_metadata(fixture.path("allowed/tree/dangling"))
            .unwrap()
            .is_symlink()
    );
}

#[cfg(all(feature = "standard", unix))]
#[tokio::test]
async fn unix_socket_acquisition_rechecks_network_after_filesystem_prompt() {
    use std::sync::{Arc, Mutex};
    use tuki_runtime::permissions::{PermissionDecision, PermissionPrompter, PermissionRequest};

    struct RevokeNetwork(Arc<Mutex<Option<PermissionsContainer>>>);
    impl PermissionPrompter for RevokeNetwork {
        fn prompt(&self, request: &PermissionRequest) -> PermissionDecision {
            assert!(matches!(
                request.descriptor.kind(),
                PermissionKind::Read | PermissionKind::Write
            ));
            // The host drops network access while granting the corresponding
            // filesystem capability. The queued socket op must not run.
            self.0
                .lock()
                .unwrap()
                .take()
                .unwrap()
                .drop_permission(&PermissionDescriptor::category(PermissionKind::Net));
            PermissionDecision::Allow
        }
    }

    let fixture = support::Fixture::new();
    for operation in ["listen", "connect"] {
        let slot = Arc::new(Mutex::new(None));
        let policy = PermissionsContainer::builder()
            .allow(PermissionDescriptor::category(PermissionKind::Net))
            .prompter(RevokeNetwork(slot.clone()))
            .build();
        *slot.lock().unwrap() = Some(policy.clone());
        let mut runtime = builder().permissions(policy).build().unwrap();
        let script = format!(
            r#"
            import {{ createServer, createConnection }} from 'node:net';
            import {{ fileURLToPath }} from 'node:url';
            const path = fileURLToPath(new URL('./socket', import.meta.url));
            await new Promise((resolve, reject) => {{
                const socket = {:?} === 'listen'
                    ? createServer().listen(path)
                    : createConnection(path);
                socket.once('listening', () => reject(Error('Unexpected listener')));
                socket.once('connect', () => reject(Error('Unexpected connection')));
                socket.once('error', error => {{
                    if (error.code === 'ERR_ACCESS_DENIED' && error.permission === 'Network') resolve();
                    else reject(error);
                }});
            }});
        "#,
            operation
        );
        fixture
            .run_entry(&mut runtime, "ipc-revoke.mjs", &script)
            .await
            .unwrap();
        assert!(
            slot.lock().unwrap().is_none(),
            "filesystem prompt was not called"
        );
        assert!(
            !fixture.path("socket").exists(),
            "unauthorized socket created"
        );
    }
}
