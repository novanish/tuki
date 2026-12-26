// META: {"runtimes":["tuki"]}
import { test, assertThrows, assertStrictEquals as equal } from '../../harness/mod.mjs';

test('Performance methods and attributes cannot be called on arbitrary receivers', () => {
    let converted = false;
    const arg = {
        toString() {
            converted = true;
            return 'test';
        },
    };
    for (const method of [
        'now',
        'mark',
        'measure',
        'getEntries',
        'getEntriesByType',
        'getEntriesByName',
        'clearMarks',
        'clearMeasures',
        'toJSON',
    ]) {
        for (const receiver of [undefined, {}, Object.create(Performance.prototype)]) {
            assertThrows(() => Performance.prototype[method].call(receiver, arg), TypeError);
        }
    }
    const getter = Object.getOwnPropertyDescriptor(Performance.prototype, 'timeOrigin').get;
    assertThrows(() => getter.call({}), TypeError);
    equal(converted, false);
});

test('Performance timeline query methods require one argument', () => {
    assertThrows(() => performance.getEntriesByType(), TypeError);
    assertThrows(() => performance.getEntriesByName(), TypeError);
    performance.mark('undefined');
    try {
        equal(performance.getEntriesByType(undefined).length, 0);
        equal(performance.getEntriesByName(undefined).length, 1);
    } finally {
        performance.clearMarks('undefined');
    }
});

test('PerformanceObserverEntryList queries check the receiver and argument count', async () => {
    const list = await new Promise((resolve) => {
        const observer = new PerformanceObserver((entries) => {
            observer.disconnect();
            resolve(entries);
        });
        observer.observe({ entryTypes: ['mark'] });
        performance.mark('observer-receiver');
    });
    try {
        for (const method of ['getEntriesByName', 'getEntriesByType']) {
            let converted = false;
            const arg = {
                toString() {
                    converted = true;
                    return 'mark';
                },
            };
            assertThrows(() => list[method].call({}, arg), TypeError);
            equal(converted, false);
            assertThrows(() => list[method](), TypeError);
            equal(list[method](undefined).length, 0);
        }
    } finally {
        performance.clearMarks('observer-receiver');
    }
});
