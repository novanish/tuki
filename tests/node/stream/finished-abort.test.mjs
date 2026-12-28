// META: {"mode": "differential"}
import { finished, PassThrough } from 'node:stream';
import { finished as finishedPromise } from 'node:stream/promises';
import { test, assertStrictEquals as equal } from '../../harness/mod.mjs';

function listenerCounts(stream) {
    const names = ['end', 'finish', 'error', 'close'];
    return names.map((name) => stream.listenerCount(name)).join();
}

test('aborting finished detaches listeners before calling back', async () => {
    const stream = new PassThrough();
    const controller = new AbortController();
    const reason = new Error('cancel observation');
    let calls = 0;
    let errors = 0;
    stream.on('error', () => errors++);
    const before = listenerCounts(stream);
    const detach = finished(stream, { signal: controller.signal }, function (error) {
        calls++;
        equal(this, stream);
        equal(error.name, 'AbortError');
        equal(error.code, 'ABORT_ERR');
        equal(error.cause, reason);
        equal(listenerCounts(stream), before);
    });
    controller.abort(reason);
    equal(calls, 1);
    equal(stream.destroyed, false);
    stream.emit('error', new Error('later error'));
    equal(errors, 1);
    detach();
    const completion = finishedPromise(stream, { cleanup: true });
    stream.resume();
    stream.end('still writable');
    await completion;
    equal(calls, 1);
});

test('canceling one finished promise preserves another observer on the same stream', async () => {
    const stream = new PassThrough();
    const controller = new AbortController();
    const completion = finishedPromise(stream, { cleanup: true });
    const before = listenerCounts(stream);
    const canceled = finishedPromise(stream, { signal: controller.signal });
    controller.abort('stop');
    const error = await canceled.catch((reason) => reason);
    equal(error.code, 'ABORT_ERR');
    equal(error.cause, 'stop');
    equal(listenerCounts(stream), before);
    stream.resume();
    stream.end();
    await completion;
});
