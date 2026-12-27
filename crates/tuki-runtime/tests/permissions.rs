use tuki_runtime::{
    builder,
    permissions::{PermissionDescriptor, PermissionKind, PermissionsContainer},
};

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
