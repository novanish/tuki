#!/usr/bin/env python3
"""Exercise RDP with stock Firefox fronts and its native heap snapshot reader.

Requires Firefox and Python 3.11+. Uses an isolated headless profile and leaves the
user's Firefox instance untouched. Normal CI covers RDP with the Rust client.
"""

import argparse
import json
import os
from pathlib import Path
import queue
import socket
import subprocess
import tempfile
import threading
import time


def read_frame(stream):
    header = bytearray()
    while True:
        byte = stream.recv(1)
        if not byte:
            raise EOFError('Connection closed')
        if byte == b':':
            break
        header.extend(byte)
        if len(header) > 256:
            raise ValueError('Protocol header exceeds 256 bytes')

    prefix = header.decode()
    length = int(prefix.split()[-1])
    if not 0 < length <= 32 * 1024 * 1024:
        raise ValueError('Protocol frame exceeds snapshot limit')
    body = bytearray()
    while len(body) < length:
        chunk = stream.recv(length - len(body))
        if not chunk:
            raise EOFError('Truncated frame')
        body.extend(chunk)
    return prefix, bytes(body)


def send(stream, data):
    body = json.dumps(data).encode()
    stream.sendall(str(len(body)).encode() + b':' + body)


def stop(process):
    if process.poll() is None:
        process.terminate()
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait()


def connect_when_ready(port, process):
    deadline = time.monotonic() + 25
    while True:
        try:
            connection = socket.create_connection(('127.0.0.1', port), timeout=1)
            connection.settimeout(30)
            return connection
        except OSError:
            if time.monotonic() >= deadline or process.poll() is not None:
                raise
            time.sleep(0.1)


def verify(firefox, tuki, directory):
    source = directory / 'main.mjs'
    source.write_text('setInterval(() => {}, 1000);\n')
    runtime = subprocess.Popen([
        str(tuki), '--no-config', '--inspect-brk=127.0.0.1:0',
        f'--localstorage-file={directory / "storage.sqlite"}', str(source),
    ], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    browser = None
    try:
        startup = queue.Queue()
        threading.Thread(target=lambda: startup.put(runtime.stderr.readline()), daemon=True).start()
        line = startup.get(timeout=15)
        address = line.strip().removeprefix('Debugger listening on rdp://')
        host, port = address.rsplit(':', 1)
        with socket.create_connection((host, int(port)), timeout=15) as stream:
            read_frame(stream)

            def request(actor, method, **fields):
                send(stream, dict(to=actor, type=method, **fields))
                while True:
                    packet = json.loads(read_frame(stream)[1])
                    if 'error' in packet:
                        raise RuntimeError(packet)
                    if packet.get('from') == actor and packet.get('type') not in [
                        'paused', 'resumed', 'evaluationResult',
                    ]:
                        return packet

            request('thread', 'attach')
            request('console', 'evaluateJSAsync', text=(
                'globalThis.retained = { bytes: new Uint8Array(512 * 1024) };'
            ))
            while json.loads(read_frame(stream)[1]).get('type') != 'evaluationResult':
                pass
            snapshot = request('memory', 'saveHeapSnapshot')['snapshotId']
            send(stream, dict(
                to='heapSnapshotFile', type='transferHeapSnapshot', snapshotId=snapshot,
            ))
            prefix, capture = read_frame(stream)
            assert prefix.startswith('bulk heapSnapshotFile '), prefix
            snapshot_path = directory / 'capture.fxsnapshot'
            snapshot_path.write_bytes(capture)

        with socket.socket() as listener:
            listener.bind(('127.0.0.1', 0))
            marionette_port = listener.getsockname()[1]
        profile = directory / 'firefox-profile'
        profile.mkdir()
        (profile / 'user.js').write_text('\n'.join([
            f'user_pref("marionette.port", {marionette_port});',
            'user_pref("browser.shell.checkDefaultBrowser", false);',
            'user_pref("browser.startup.homepage_override.mstone", "ignore");',
            'user_pref("datareporting.policy.dataSubmissionPolicyBypassNotification", true);',
            'user_pref("devtools.chrome.enabled", true);',
        ]))
        with (directory / 'firefox.log').open('w') as log:
            browser = subprocess.Popen([
                str(firefox), '--headless', '--no-remote', '--profile', str(profile),
                '--marionette', 'about:blank',
            ], stdout=log, stderr=subprocess.STDOUT, env={
                **os.environ, 'MOZ_REMOTE_ALLOW_SYSTEM_ACCESS': '1',
            })
            try:
                with connect_when_ready(marionette_port, browser) as marionette:
                    read_frame(marionette)
                    sequence = 0

                    def command(name, parameters):
                        nonlocal sequence
                        sequence += 1
                        send(marionette, [0, sequence, name, parameters])
                        response = json.loads(read_frame(marionette)[1])
                        if response[2]:
                            raise RuntimeError(response[2])
                        return response[3]

                    session = command('WebDriver:NewSession', {})
                    command('Marionette:SetContext', {'value': 'chrome'})
                    heap = command('WebDriver:ExecuteScript', {
                        'script': '''const snapshot = ChromeUtils.readHeapSnapshot(arguments[0]);
                            const census = snapshot.takeCensus({
                                breakdown: { by: 'count', count: true, bytes: true },
                            });
                            return { census, root: snapshot.computeDominatorTree().root };''',
                        'args': [str(snapshot_path)], 'newSandbox': True, 'sandbox': 'system',
                    })['value']
                    assert heap['census']['count'] > 100, heap
                    assert heap['census']['bytes'] >= 512 * 1024, heap
                    script = Path(__file__).with_suffix('.js').read_text()
                    fronts = command('WebDriver:ExecuteAsyncScript', {
                        'script': script, 'args': [host, int(port)],
                        'newSandbox': True, 'sandbox': 'system',
                    })['value']
                    if 'error' in fronts:
                        raise RuntimeError(fronts)
                    print(json.dumps({
                        'firefox': session['capabilities']['browserVersion'],
                        'heapReader': heap, 'fronts': fronts['value'],
                    }))
                    command('Marionette:Quit', {'flags': ['eForceQuit']})
                    browser.wait(timeout=10)
            except Exception:
                print((directory / 'firefox.log').read_text())
                raise
    finally:
        if browser:
            stop(browser)
        stop(runtime)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--firefox', required=True, type=Path, help='Firefox executable')
    parser.add_argument('--tuki', type=Path, default=Path('target/release/tuki'))
    arguments = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix='tuki-firefox-inspector-') as directory:
        verify(arguments.firefox.resolve(), arguments.tuki.resolve(), Path(directory))


if __name__ == '__main__':
    main()
