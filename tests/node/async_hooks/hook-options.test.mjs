import { AsyncResource, createHook } from 'node:async_hooks';
import {
    test,
    assertEquals,
    assertStrictEquals as equal,
    assertThrows,
} from '../../harness/mod.mjs';

test('createHook rejects missing callbacks and validates trackPromises', () => {
    assertThrows(() => createHook(), { name: 'TypeError' });
    assertThrows(() => createHook(null), { name: 'TypeError' });
    for (const trackPromises of [null, 0, 1, 'true', {}, []]) {
        assertThrows(() => createHook({ trackPromises }), {
            name: 'TypeError',
            code: 'ERR_INVALID_ARG_TYPE',
        });
    }
    assertThrows(() => createHook({ trackPromises: false, promiseResolve() {} }), {
        name: 'TypeError',
        code: 'ERR_INVALID_ARG_VALUE',
        message:
            "The argument 'trackPromises' must not be false when promiseResolve is enabled. Received false",
    });

    let calls = 0;
    const hook = createHook({
        trackPromises: false,
        init(id, type) {
            if (type === 'ExplicitResource') calls++;
        },
    }).enable();
    try {
        new AsyncResource('ExplicitResource');
    } finally {
        hook.disable();
    }
    equal(calls, 1);

    // Object destructuring boxes primitives and accepts arrays.
    for (const options of [false, 1, 'text', [], {}]) {
        const empty = createHook(options);
        equal(empty.enable(), empty);
        equal(empty.disable(), empty);
    }
});

test('createHook reads each options property once before validating it', () => {
    const reads = [];
    const options = new Proxy(
        {},
        {
            get(target, property) {
                reads.push(property);
                return property === 'init' ? 1 : undefined;
            },
        },
    );
    assertThrows(() => createHook(options), {
        name: 'TypeError',
        code: 'ERR_ASYNC_CALLBACK',
    });
    assertEquals(reads, ['init', 'before', 'after', 'destroy', 'promiseResolve', 'trackPromises']);
    assertThrows(
        () =>
            createHook({
                init: 1,
                get before() {
                    throw new Error('getter');
                },
            }),
        { message: 'getter' },
    );
});
