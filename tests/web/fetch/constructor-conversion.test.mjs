// META: {"runtimes":["tuki"]}
import { test, assertThrows, assertStrictEquals as equal } from '../../harness/mod.mjs';

test('unparseable websocket and event source URLs throw a DOMException', () => {
    for (const url of ['invalid', 'http://[invalid', '']) {
        for (const Constructor of [WebSocket, EventSource]) {
            const error = assertThrows(() => new Constructor(url), { name: 'SyntaxError' });
            equal(error instanceof DOMException, true);
        }
    }
});

test('WebSocket converts protocols before parsing the URL', () => {
    const error = new Error('iterator getter');
    let reads = 0;
    const protocols = {
        get [Symbol.iterator]() {
            reads++;
            throw error;
        },
    };
    equal(
        assertThrows(() => new WebSocket('invalid', protocols)),
        error,
    );
    equal(reads, 1);
});

test('WebSocket uses the protocol iterator returned by a single getter read', () => {
    let reads = 0;
    const protocols = {
        get [Symbol.iterator]() {
            if (++reads === 1) {
                return function* () {
                    equal(this, protocols);
                    yield 'duplicate';
                    yield 'duplicate';
                };
            }
        },
    };
    assertThrows(() => new WebSocket('ws://localhost', protocols), { name: 'SyntaxError' });
    equal(reads, 1);
});

test('a null protocol iterator falls back to DOMString conversion', () => {
    let stringReads = 0;
    const protocols = {
        [Symbol.iterator]: null,
        toString() {
            stringReads++;
            return 'invalid protocol';
        },
    };
    assertThrows(() => new WebSocket('ws://localhost', protocols), { name: 'SyntaxError' });
    equal(stringReads, 1);
});

test('EventSource converts its options before parsing the URL', () => {
    const error = new Error('withCredentials getter');
    let reads = 0;
    equal(
        assertThrows(
            () =>
                new EventSource('invalid', {
                    get withCredentials() {
                        reads++;
                        throw error;
                    },
                }),
        ),
        error,
    );
    equal(reads, 1);
});
