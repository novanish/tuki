// META: {"mode": "differential"}
import {
    AsyncLocalStorage,
    AsyncResource,
    createHook,
    executionAsyncId,
    executionAsyncResource,
    triggerAsyncId,
} from 'node:async_hooks';
import { test, assertStrictEquals as equal } from '../../harness/mod.mjs';

test('AsyncLocalStorage.bind reuses the resource created at binding time', () => {
    const storage = new AsyncLocalStorage();
    const parent = executionAsyncId();
    const calls = [];
    let resource;
    let id;
    const hook = createHook({
        init(asyncId, type, trigger, current) {
            if (type !== 'readRequest') return;
            resource = current;
            id = asyncId;
            calls.push('init');
        },
        before(asyncId) {
            if (asyncId === id) calls.push('before');
        },
        after(asyncId) {
            if (asyncId === id) calls.push('after');
        },
    });
    function readRequest() {
        equal(executionAsyncResource(), resource);
        equal(executionAsyncId(), id);
        equal(triggerAsyncId(), parent);
        return storage.getStore();
    }
    hook.enable();
    try {
        const bound = storage.run('captured', () => AsyncLocalStorage.bind(readRequest));
        equal(resource instanceof AsyncResource, true);
        const caller = new AsyncResource('caller');
        caller.runInAsyncScope(() => {
            equal(bound(), 'captured');
            equal(bound(), 'captured');
            equal(executionAsyncResource(), caller);
            equal(storage.getStore(), undefined);
        });
    } finally {
        hook.disable();
    }
    equal(calls.join(), 'init,before,after,before,after');
});

test('AsyncResource.bind uses the callback name unless given an explicit type', () => {
    const types = [];
    const hook = createHook({
        init(id, type) {
            types.push(type);
        },
    });
    function handleRequest() {}
    hook.enable();
    try {
        AsyncResource.bind(handleRequest);
        AsyncResource.bind(handleRequest, 'custom');
        AsyncResource.bind(() => {});
    } finally {
        hook.disable();
    }
    equal(types.join(), 'handleRequest,custom,bound-anonymous-fn');
});
