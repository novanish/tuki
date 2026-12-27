// META: {"runtimes":["tuki"]}
import Tuki, { sleep, sleepSync } from 'tuki:runtime';
import {
    test,
    assert,
    assertStrictEquals as equal,
    assertThrows,
    assertRejects,
} from '../harness/mod.mjs';

test('sleep exports share the default runtime API and return undefined', async () => {
    equal(Tuki.sleep, sleep);
    equal(Tuki.sleepSync, sleepSync);
    equal(sleepSync(0), undefined);
    equal(sleepSync(-0), undefined);
    equal(sleepSync(0.9), undefined);
    equal(await sleep(0), undefined);
    equal(await sleep(-0), undefined);
    equal(await sleep(0.9), undefined);
});

test('sleep validates number types and finite duration bounds', async () => {
    for (const value of [undefined, null, true, '1', 1n, Symbol('duration'), {}, []]) {
        assertThrows(() => sleepSync(value), TypeError);
        const pending = sleep(value);
        assert(pending instanceof Promise);
        await assertRejects(() => pending, TypeError);
    }
    for (const value of [-1, -0.1, NaN, Infinity, -Infinity, 2_147_483_648, Number.MAX_VALUE]) {
        assertThrows(() => sleepSync(value), RangeError);
        await assertRejects(() => sleep(value), RangeError);
    }
});

test('sleep uses native timers and preserves microtask ordering', async () => {
    const original = globalThis.setTimeout;
    let pending;
    const order = [];
    try {
        globalThis.setTimeout = () => {
            throw Error('setTimeout was used');
        };
        pending = sleep(0).then(() => order.push('timer'));
        queueMicrotask(() => order.push('microtask'));
        order.push('synchronous');
    } finally {
        globalThis.setTimeout = original;
    }
    await pending;
    equal(order.join(','), 'synchronous,microtask,timer');
});

test('sleepSync blocks this runtime and asynchronous sleeps remain concurrent', async () => {
    let completed = false;
    const pending = sleep(0).then(() => {
        completed = true;
    });
    const start = performance.now();
    sleepSync(8);
    assert(performance.now() - start >= 7);
    equal(completed, false);
    await pending;
    equal(completed, true);
    await Promise.all([sleep(1), sleep(2), sleep(3)]);
});
