// META: {"mode": "differential"}
import { Buffer } from 'node:buffer';
import { test, assertStrictEquals as equal, assertThrows } from '../../harness/mod.mjs';

test('Buffer fill rejects BigInt before writing any bytes', () => {
    const bytes = Buffer.from([1, 2, 3, 4]);
    for (const value of [1n, Object(2n), { valueOf: () => 3n }]) {
        assertThrows(() => bytes.fill(value, 1, 3), TypeError);
        equal(bytes.toString('hex'), '01020304');
        assertThrows(() => Buffer.alloc(4, value), TypeError);
    }
});

test('Buffer fill skips empty ranges and coerces numeric objects once', () => {
    const bytes = Buffer.alloc(3);
    let calls = 0;
    const value = {
        valueOf() {
            calls++;
            return 257;
        },
    };
    equal(bytes.fill(1n, 1, 1), bytes);
    equal(Buffer.alloc(0, 1n).length, 0);
    equal(bytes.fill(value, 1), bytes);
    equal(calls, 1);
    equal(bytes.toString('hex'), '000101');
});
