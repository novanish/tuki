import assert from 'node:assert/strict';
import {
    MessageChannel,
    Worker,
    isMarkedAsUntransferable,
    markAsUncloneable,
    markAsUntransferable,
    receiveMessageOnPort,
} from 'node:worker_threads';
import { test } from '../../harness/mod.mjs';

test('untransferable marks are weak identity marks independent of cloning', () => {
    assert.equal(markAsUntransferable.length, 1);
    assert.equal(isMarkedAsUntransferable.length, 1);

    for (const primitive of [undefined, null, 1, 'text', Symbol('symbol')]) {
        assert.equal(markAsUntransferable(primitive), undefined);
        assert.equal(isMarkedAsUntransferable(primitive), false);
    }

    const buffer = new ArrayBuffer(8);
    const plain = { value: 42 };
    const fn = () => {};
    const uncloneable = {};
    markAsUncloneable(uncloneable);
    assert.equal(isMarkedAsUntransferable(uncloneable), false);

    for (const object of [buffer, plain, fn]) {
        const keys = Reflect.ownKeys(object);
        assert.equal(isMarkedAsUntransferable(object), false);
        assert.equal(markAsUntransferable(object), undefined);
        assert.equal(markAsUntransferable(object), undefined);
        assert.equal(isMarkedAsUntransferable(object), true);
        assert.deepEqual(Reflect.ownKeys(object), keys);
        assert.equal(isMarkedAsUntransferable(new Proxy(object, {})), false);
    }

    const clone = structuredClone(plain);
    assert.deepEqual(clone, plain);
    assert.equal(isMarkedAsUntransferable(clone), false);
    assert.equal(structuredClone(buffer).byteLength, 8);
});

test('marked buffers and ports cannot be transferred, without detaching other entries', async () => {
    const outer = new MessageChannel();
    const inner = new MessageChannel();
    const buffer = new ArrayBuffer(8);
    const transferable = new ArrayBuffer(4);
    markAsUntransferable(buffer);
    markAsUntransferable(inner.port1);
    const error = { name: 'DataCloneError' };

    try {
        assert.throws(() => structuredClone(buffer, { transfer: [transferable, buffer] }), error);
        assert.throws(() => structuredClone(inner.port1, { transfer: [inner.port1] }), error);
        assert.throws(() => outer.port1.postMessage(buffer, [transferable, buffer]), error);
        assert.throws(() => outer.port1.postMessage(inner.port1, [inner.port1]), error);

        assert.equal(buffer.byteLength, 8);
        assert.equal(transferable.byteLength, 4);
        assert.equal(receiveMessageOnPort(outer.port2), undefined);

        inner.port2.postMessage('still usable');
        assert.deepEqual(receiveMessageOnPort(inner.port1), { message: 'still usable' });
        outer.port1.postMessage(buffer);
        const received = receiveMessageOnPort(outer.port2).message;
        assert.equal(received.byteLength, 8);
        assert.equal(isMarkedAsUntransferable(received), false);

        assert.throws(
            () => new Worker('', { eval: true, workerData: buffer, transferList: [buffer] }),
            error,
        );
        const worker = new Worker(
            "require('node:worker_threads').parentPort.on('message', () => {});",
            { eval: true },
        );
        try {
            assert.throws(() => worker.postMessage(buffer, [buffer]), error);
            assert.equal(buffer.byteLength, 8);
        } finally {
            await worker.terminate();
        }
    } finally {
        outer.port1.close();
        outer.port2.close();
        inner.port1.close();
        inner.port2.close();
    }
});
