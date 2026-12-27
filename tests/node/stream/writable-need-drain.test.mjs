import { Writable, Duplex } from 'node:stream';
import { test, assertStrictEquals as equal } from '../../harness/mod.mjs';

test('writableNeedDrain is false after ending or destroying a backpressured stream', async () => {
    for (const Stream of [Writable, Duplex]) {
        for (const action of ['end', 'destroy']) {
            let complete;
            const stream = new Stream({
                highWaterMark: 1,
                read() {
                    this.push(null);
                },
                write(chunk, encoding, callback) {
                    complete = callback;
                },
            });
            let drains = 0;
            stream.on('drain', () => drains++);
            const finished = new Promise((resolve) =>
                stream.once(action === 'end' ? 'finish' : 'close', resolve),
            );
            equal(stream.writableNeedDrain, false);
            equal(stream.write('x'), false);
            equal(stream.writableNeedDrain, true);
            stream[action]();
            equal(stream.writableNeedDrain, false);
            complete();
            await finished;
            equal(stream.writableNeedDrain, false);
            equal(drains, 0);
            stream.destroy();
        }
    }
});
