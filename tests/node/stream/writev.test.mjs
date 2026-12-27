import { Writable, Duplex } from 'node:stream';
import { test, assertEquals, assertStrictEquals as equal } from '../../harness/mod.mjs';

test('Writable and Duplex use writev for batches and for a write without write', async () => {
    for (const Stream of [Writable, Duplex]) {
        const events = [];
        const stream = new Stream({
            read() {
                this.push(null);
            },
            writev(chunks, callback) {
                events.push([
                    'writev',
                    chunks.map((entry) => entry.chunk.toString()),
                    chunks.allBuffers,
                ]);
                callback();
            },
        });
        stream.write('single', () => events.push(['cb', 'single']));
        stream.cork();
        stream.cork();
        stream.write('a', () => events.push(['cb', 'a']));
        stream.write('b', () => events.push(['cb', 'b']));
        stream.uncork();
        equal(events.length, 1);
        stream.uncork();
        equal(events.length, 2);
        equal(stream.writableLength, 0);
        await new Promise((resolve, reject) =>
            stream.end((error) => (error ? reject(error) : resolve())),
        );
        assertEquals(events, [
            ['writev', ['single'], undefined],
            ['writev', ['a', 'b'], true],
            ['cb', 'single'],
            ['cb', 'a'],
            ['cb', 'b'],
        ]);
        stream.destroy();
    }
});

test('writev batches buffered writes after an asynchronous write and preserves callback order', async () => {
    const events = [];
    let complete;
    const stream = new Writable({
        highWaterMark: 2,
        write(chunk, encoding, callback) {
            events.push(['write', chunk.toString()]);
            complete = callback;
        },
        writev(chunks, callback) {
            events.push([
                'writev',
                chunks.map((entry) => entry.chunk.toString()),
                chunks.allBuffers,
            ]);
            setImmediate(callback);
        },
        final(callback) {
            events.push(['final']);
            callback();
        },
    });
    stream.write('a', () => events.push(['cb', 'a']));
    equal(
        stream.write('b', () => events.push(['cb', 'b'])),
        false,
    );
    equal(
        stream.write('c', () => events.push(['cb', 'c'])),
        false,
    );
    equal(stream.writableLength, 3);
    const finished = new Promise((resolve, reject) =>
        stream.end((error) => (error ? reject(error) : resolve())),
    );
    complete();
    await finished;
    equal(stream.writableLength, 0);
    assertEquals(events, [
        ['write', 'a'],
        ['writev', ['b', 'c'], true],
        ['cb', 'a'],
        ['cb', 'b'],
        ['cb', 'c'],
        ['final'],
    ]);
});

test('writev retains object-mode values and reports errors to every write callback', async () => {
    const marker = new Error('failed batch');
    const errors = [];
    let chunks;
    let batchCalled = false;
    const stream = new Writable({
        objectMode: true,
        writev(entries, callback) {
            batchCalled = true;
            chunks = entries.map(({ chunk, encoding }) => [chunk, encoding]);
            equal(entries.allBuffers, false);
            callback(marker);
        },
    });
    const batchClosed = new Promise((resolve) => stream.once('close', resolve));
    stream.on('error', (error) => errors.push(error));
    stream.cork();
    stream.write({ id: 1 }, (error) => errors.push(error));
    stream.write({ id: 2 }, 'custom', (error) => errors.push(error));
    stream.uncork();
    await batchClosed;
    equal(batchCalled, true);
    assertEquals(chunks, [
        [{ id: 1 }, null],
        [{ id: 2 }, 'custom'],
    ]);
    equal(errors.length, 3);
    for (const error of errors) equal(error, marker);
});

test('destroying an active vector write settles every callback only once', async () => {
    const marker = new Error('cancelled');
    const callbacks = [];
    let complete;
    const stream = new Writable({
        writev(chunks, callback) {
            complete = callback;
        },
    });
    const closed = new Promise((resolve) => stream.once('close', resolve));
    stream.on('error', () => {});
    stream.cork();
    stream.write('a', (error) => callbacks.push(['a', error]));
    stream.write('b', (error) => callbacks.push(['b', error]));
    stream.uncork();
    stream.write('c', (error) => callbacks.push(['c', error]));
    stream.destroy(marker);
    complete(marker);
    await closed;
    assertEquals(
        callbacks.map(([value]) => value),
        ['a', 'b', 'c'],
    );
    for (const [, error] of callbacks) equal(error, marker);
});
