import { EventEmitter, once, on, getEventListeners } from 'node:events';
import {
    test,
    assertStrictEquals as equal,
    assertRejects,
    assertThrows,
} from '../../harness/mod.mjs';

test('once and on abort despite stopped signal propagation and remove emitter listeners', async () => {
    const controller = new AbortController();
    const reason = new Error('reason');
    const { signal } = controller;
    signal.addEventListener('abort', (event) => event.stopImmediatePropagation());
    const emitter = new EventEmitter();
    const pending = once(emitter, 'data', { signal });
    const iterator = on(emitter, 'chunk', { signal });
    const next = iterator.next();
    const checkOnce = assertRejects(() => pending, { code: 'ABORT_ERR' });
    const checkNext = assertRejects(() => next, { code: 'ABORT_ERR' });
    controller.abort(reason);
    equal(emitter.listenerCount('data'), 0);
    equal(emitter.listenerCount('chunk'), 0);
    equal(emitter.listenerCount('error'), 0);
    equal(getEventListeners(signal, 'abort').length, 1);
    equal((await checkOnce).cause, reason);
    equal((await checkNext).cause, reason);
    equal((await iterator.next()).done, true);
});

test('once and on remove their protected abort listeners on normal completion and errors', async () => {
    const controller = new AbortController();
    const { signal } = controller;
    const emitter = new EventEmitter();

    const first = once(emitter, 'data', { signal });
    equal(getEventListeners(signal, 'abort').length, 1);
    emitter.emit('data', 'ok');
    equal((await first)[0], 'ok');
    equal(getEventListeners(signal, 'abort').length, 0);

    const second = once(emitter, 'data', { signal });
    const failure = assertRejects(() => second, { message: 'failure' });
    emitter.emit('error', new Error('failure'));
    await failure;
    equal(getEventListeners(signal, 'abort').length, 0);

    const iterator = on(emitter, 'data', { signal });
    equal(getEventListeners(signal, 'abort').length, 1);
    await iterator.return();
    equal(getEventListeners(signal, 'abort').length, 0);
    equal(emitter.listenerCount('data'), 0);
    equal(emitter.listenerCount('error'), 0);
});

test('once and on reject invalid signal options before registering emitter listeners', async () => {
    const emitter = new EventEmitter();
    for (const signal of [null, 1, {}]) {
        await assertRejects(() => once(emitter, 'data', { signal }), {
            code: 'ERR_INVALID_ARG_TYPE',
        });
        assertThrows(() => on(emitter, 'data', { signal }), { code: 'ERR_INVALID_ARG_TYPE' });
        equal(emitter.listenerCount('data'), 0);
        equal(emitter.listenerCount('error'), 0);
    }
});
