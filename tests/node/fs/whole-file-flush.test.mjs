import assert from 'node:assert/strict';
import fs from 'node:fs';
import fsp from 'node:fs/promises';
import { test } from '../../harness/mod.mjs';

function callbackWrite(fn, file, data, options) {
    return new Promise((resolve, reject) => {
        fn(file, data, options, (error) => (error ? reject(error) : resolve()));
    });
}

test('writeFile and appendFile validate and honor flush on regular files', async () => {
    const directory = fs.mkdtempSync('tuki-flush-');
    const file = directory + '/data';

    try {
        for (const sync of [fs.writeFileSync, fs.appendFileSync]) {
            assert.throws(() => sync(file, 'x', { flush: 'true' }), {
                code: 'ERR_INVALID_ARG_TYPE',
            });
        }
        for (const asyncWrite of [fs.writeFile, fs.appendFile]) {
            assert.throws(() => asyncWrite(file, 'x', { flush: 1 }, () => {}), {
                code: 'ERR_INVALID_ARG_TYPE',
            });
        }
        for (const promise of [fsp.writeFile, fsp.appendFile]) {
            await assert.rejects(promise(file, 'x', { flush: 'true' }), {
                code: 'ERR_INVALID_ARG_TYPE',
            });
        }

        assert.equal(fs.existsSync(file), false);
        fs.writeFileSync(file, 'a', { flush: true });
        await callbackWrite(fs.appendFile, file, 'b', { flush: true });
        await fsp.appendFile(file, 'c', { flush: true });

        const descriptor = fs.openSync(file, 'a');
        try {
            fs.writeFileSync(descriptor, 'd', { flush: true });
            await callbackWrite(fs.appendFile, descriptor, 'e', { flush: true });
            assert.equal(fs.fstatSync(descriptor).size, 5);
        } finally {
            fs.closeSync(descriptor);
        }

        const handle = await fsp.open(file, 'a');
        try {
            await assert.rejects(handle.writeFile('x', { flush: 'true' }), {
                code: 'ERR_INVALID_ARG_TYPE',
            });
            await handle.appendFile('f', { flush: true });
        } finally {
            await handle.close();
        }

        assert.equal(fs.readFileSync(file, 'utf8'), 'abcdef');
    } finally {
        fs.rmSync(directory, { recursive: true, force: true });
    }
});

test(
    'flush propagates fsync errors and does not close supplied descriptors',
    async () => {
        const error = { code: 'EINVAL', syscall: 'fsync' };

        for (const sync of [fs.writeFileSync, fs.appendFileSync]) {
            assert.throws(() => sync('/dev/null', 'x', { flush: true }), error);
        }
        for (const asyncWrite of [fs.writeFile, fs.appendFile]) {
            await assert.rejects(
                callbackWrite(asyncWrite, '/dev/null', 'x', { flush: true }),
                error,
            );
        }
        for (const promise of [fsp.writeFile, fsp.appendFile]) {
            await assert.rejects(promise('/dev/null', 'x', { flush: true }), error);
        }
        const descriptor = fs.openSync('/dev/null', 'w');
        try {
            assert.throws(() => fs.writeFileSync(descriptor, 'x', { flush: true }), error);
            await assert.rejects(
                callbackWrite(fs.writeFile, descriptor, 'x', { flush: true }),
                error,
            );
            assert.equal(fs.writeSync(descriptor, 'x'), 1);
        } finally {
            fs.closeSync(descriptor);
        }

        // Node validates the option for an already-open FileHandle but does not sync it.
        const handle = await fsp.open('/dev/null', 'w');
        try {
            await fsp.writeFile(handle, 'x', { flush: true });
            await handle.appendFile('x', { flush: true });
        } finally {
            await handle.close();
        }
    },
    { skip: process.platform !== 'linux' ? 'Linux /dev/null does not support fsync' : undefined },
);
