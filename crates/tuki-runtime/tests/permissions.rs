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
        .allow(PermissionDescriptor::new(PermissionKind::Net, "0.0.0.0:0").unwrap())
        .allow(
            PermissionDescriptor::new(PermissionKind::Net, &format!("localhost:{port}")).unwrap(),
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
