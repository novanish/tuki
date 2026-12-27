import { test, assert, assertStrictEquals as equal } from '../harness/mod.mjs';

function capture(depth = 40) {
    if (depth === 0) return new Error('marker');
    return capture(depth - 1);
}

function frames(error) {
    return error.stack.split('\n').filter((line) => line.trimStart().startsWith('at '));
}

test('error stack limits are data properties and are captured when the error is created', () => {
    const original = Object.getOwnPropertyDescriptor(Error, 'stackTraceLimit');
    try {
        equal(original.value, 10);
        equal(original.writable, true);
        equal(original.configurable, true);
        equal(original.enumerable, true);
        Error.stackTraceLimit = 20;
        const error = capture();
        Error.stackTraceLimit = 0;
        equal(frames(error).length, 20);
        const empty = capture();
        Error.stackTraceLimit = 20;
        equal(frames(empty).length, 0);
    } finally {
        Object.defineProperty(Error, 'stackTraceLimit', original);
    }
});

test('error stack limits support fractions, non-finite numbers and absent values', () => {
    const original = Object.getOwnPropertyDescriptor(Error, 'stackTraceLimit');
    try {
        for (const [limit, count] of [
            [2.8, 2],
            [-1, 0],
            [NaN, 0],
            [-Infinity, 0],
        ]) {
            Error.stackTraceLimit = limit;
            equal(frames(capture()).length, count);
        }
        Error.stackTraceLimit = Infinity;
        assert(frames(capture()).length > 20);
        for (const limit of ['20', null, undefined, {}]) {
            Error.stackTraceLimit = limit;
            equal(capture().stack, undefined);
        }
        delete Error.stackTraceLimit;
        equal(capture().stack, undefined);
        let called = false;
        Object.defineProperty(Error, 'stackTraceLimit', {
            get() {
                called = true;
                return 20;
            },
            configurable: true,
        });
        equal(capture().stack, undefined);
        equal(called, false);
    } finally {
        Object.defineProperty(Error, 'stackTraceLimit', original);
    }
});

test('captureStackTrace uses data limits without calling accessors', () => {
    const original = Object.getOwnPropertyDescriptor(Error, 'stackTraceLimit');
    try {
        let called = false;
        Object.defineProperty(Error, 'stackTraceLimit', {
            get() {
                called = true;
                return 20;
            },
            configurable: true,
        });
        const target = {};
        Error.captureStackTrace(target);
        equal(called, false);
        equal(target.stack, undefined);
        const descriptor = Object.getOwnPropertyDescriptor(target, 'stack');
        equal(typeof descriptor.get, 'function');
        equal(descriptor.enumerable, false);
        equal(descriptor.configurable, true);

        Object.defineProperty(Error, 'stackTraceLimit', {
            value: 2,
            writable: true,
            configurable: true,
        });
        function capture() {
            const target = {};
            Error.captureStackTrace(target);
            return target;
        }
        equal(frames(capture()).length, 2);
        const absent = {};
        Error.captureStackTrace(absent, function missingConstructor() {});
        equal(frames(absent).length, 0);
    } finally {
        Object.defineProperty(Error, 'stackTraceLimit', original);
    }
});
