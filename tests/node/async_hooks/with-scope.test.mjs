import { AsyncLocalStorage } from 'node:async_hooks';
import { test, assertStrictEquals as equal, assertThrows } from '../../harness/mod.mjs';

test('withScope supports nested using scopes and restores unrelated storage changes', () => {
    const storage = new AsyncLocalStorage({ defaultValue: 'default' });
    const second = new AsyncLocalStorage();

    {
        using outer = storage.withScope('outer');
        equal(storage.getStore(), 'outer');
        {
            using inner = storage.withScope(undefined);
            equal(storage.getStore(), undefined);
            second.enterWith('preserved');
        }
        equal(storage.getStore(), 'outer');
        equal(second.getStore(), 'preserved');
    }
    equal(storage.getStore(), 'default');
    equal(second.getStore(), 'preserved');
});

test('withScope restores the previous store on exception and disposal is idempotent', () => {
    const storage = new AsyncLocalStorage();
    storage.enterWith('previous');
    assertThrows(
        () => {
            using scope = storage.withScope('temporary');
            equal(storage.getStore(), 'temporary');
            throw new Error('marker');
        },
        { message: 'marker' },
    );
    equal(storage.getStore(), 'previous');

    const scope = storage.withScope('manual');
    equal(storage.getStore(), 'manual');
    scope.dispose();
    equal(storage.getStore(), 'previous');
    storage.enterWith('later');
    scope[Symbol.dispose]();
    scope.dispose();
    equal(storage.getStore(), 'later');
});

test('withScope captures the inner store for asynchronous work', async () => {
    const storage = new AsyncLocalStorage({ defaultValue: 'outside' });
    let read;
    {
        using scope = storage.withScope('inside');
        read = Promise.resolve().then(() => storage.getStore());
    }
    equal(storage.getStore(), 'outside');
    equal(await read, 'inside');
});
