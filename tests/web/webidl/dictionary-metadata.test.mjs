// META: {"runtimes":["tuki"]}
import { test, assertStrictEquals as equal } from '../../harness/mod.mjs';

test('first and later Web IDL dictionary conversions ignore inherited metadata properties', () => {
    let poisonReads = 0;
    const poison = () => {
        poisonReads++;
        throw new Error('Internal dictionary metadata read an inherited property');
    };
    Object.defineProperty(Object.prototype, 'required', {
        configurable: true,
        get: poison,
    });
    Object.defineProperty(Object.prototype, 'defaultValue', {
        configurable: true,
        get: poison,
    });
    const encodings = [];
    const times = [];

    try {
        for (let index = 0; index < 2; index++) {
            encodings.push(new TextDecoder('utf-8', {}).encoding);
            times.push(new PerformanceMark('internal-metadata', { startTime: 7 }).startTime);
        }
    } finally {
        delete Object.prototype.required;
        delete Object.prototype.defaultValue;
    }

    equal(poisonReads, 0);
    equal(encodings.join(','), 'utf-8,utf-8');
    equal(times.join(','), '7,7');
});

test('absent defaults cannot be replaced with inherited values', () => {
    Object.defineProperty(Object.prototype, 'defaultValue', {
        configurable: true,
        value: -42,
    });
    let mark;
    try {
        mark = performance.mark('absent-metadata');
    } finally {
        delete Object.prototype.defaultValue;
        performance.clearMarks('absent-metadata');
    }

    equal(mark.startTime >= 0, true);
});

test('inherited members of actual dictionary arguments are still converted', () => {
    const options = Object.create({
        fatal: true,
        ignoreBOM: true,
    });
    const decoder = new TextDecoder('utf-8', options);

    equal(decoder.fatal, true);
    equal(decoder.ignoreBOM, true);
    equal(new PerformanceMark('inherited-option', Object.create({ startTime: 9 })).startTime, 9);
});
