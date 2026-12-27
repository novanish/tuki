// META: {"runtimes":["tuki"]}
import { addAbortListener, EventEmitter, once, on } from 'node:events';
import { test, assertStrictEquals as equal, assertRejects } from '../../harness/mod.mjs';

test('addAbortListener ignores shadowed signal methods and getters', () => {
    const controller = new AbortController();
    const signal = controller.signal;
    Object.defineProperty(signal, 'aborted', {
        get() {
            throw new Error('shadowed');
        },
    });
    signal.removeEventListener = () => {
        throw new Error('shadowed');
    };
    let calls = 0;
    const disposable = addAbortListener(signal, () => calls++);
    disposable[Symbol.dispose]();
    controller.abort();
    equal(calls, 0);
});

test('once and on ignore shadowed abort signal methods and getters', async () => {
    const controller = new AbortController();
    const signal = controller.signal;
    const fail = () => {
        throw new Error('shadowed');
    };
    Object.defineProperty(signal, 'aborted', { get: fail });
    Object.defineProperty(signal, 'reason', { get: fail });
    signal.addEventListener = fail;
    signal.removeEventListener = fail;

    const emitter = new EventEmitter();
    const pending = once(emitter, 'data', { signal });
    const iterator = on(emitter, 'chunk', { signal });
    const next = iterator.next();
    const onceFailure = assertRejects(() => pending, { code: 'ABORT_ERR' });
    const nextFailure = assertRejects(() => next, { code: 'ABORT_ERR' });
    controller.abort('reason');
    equal((await onceFailure).cause, 'reason');
    equal((await nextFailure).cause, 'reason');
    equal(emitter.listenerCount('data'), 0);
    equal(emitter.listenerCount('chunk'), 0);
});
