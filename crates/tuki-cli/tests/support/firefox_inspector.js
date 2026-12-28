const done = arguments[arguments.length - 1];
(async () => {
    const { require } = ChromeUtils.importESModule(
        'resource://devtools/shared/loader/Loader.sys.mjs',
    );
    const { DevToolsClient } = require('devtools/client/devtools-client');
    const { CommandsFactory } = require('devtools/shared/commands/commands-factory');
    const transport = await DevToolsClient.socketConnect({
        host: arguments[0],
        port: arguments[1],
    });
    const client = new DevToolsClient(transport);
    await client.connect();
    const commands = await CommandsFactory.forRemoteTab(1, { client });
    let snapshotPath;
    try {
        await commands.targetCommand.startListening();
        const resources = [];
        const types = commands.resourceCommand.TYPES;
        await commands.resourceCommand.watchResources(
            [types.CONSOLE_MESSAGE, types.SESSION_STORAGE, types.LOCAL_STORAGE],
            {
                onAvailable: (items) => resources.push(...items),
            },
        );
        const storage = resources.find((resource) => resource.resourceKey === 'sessionStorage');
        const local = resources.find((resource) => resource.resourceKey === 'localStorage');
        if (!storage || !local) throw new Error('Missing transformed storage resources');
        const updates = [];
        storage.on('single-store-update', (event) => updates.push(event));
        const target = commands.targetCommand.targetFront;
        const console = await target.getFront('console');
        async function evaluate(text, mapped) {
            const result = new Promise((resolve) => console.once('evaluationResult', resolve));
            await console.evaluateJSAsync({ text, mapped });
            return result;
        }
        await evaluate(
            'console.log("Firefox frontend console"); sessionStorage.setItem("firefox", "42"); localStorage.setItem("persisted", "yes");',
        );
        const awaited = await evaluate(
            '(async () => { await new Promise(resolve => setTimeout(resolve, 25)); return { devtoolsWrappedAwaitResultValue: 42 }; })()',
            { await: true, awaitResultWrapped: true },
        );
        const rows = await storage.getStoreObjects('tuki-debugger://runtime/1');
        const value = await rows.data[0].value.string();
        const localRows = await local.getStoreObjects('tuki-debugger://runtime/1');
        const localValue = await localRows.data[0].value.string();
        const memory = await target.getFront('memory');
        await memory.forceGarbageCollection();
        await memory.forceCycleCollection();
        snapshotPath = await memory.saveHeapSnapshot();
        const heap = ChromeUtils.readHeapSnapshot(snapshotPath);
        const census = heap.takeCensus({ breakdown: { by: 'count', count: true, bytes: true } });
        await new Promise((resolve) => setTimeout(resolve, 250));
        const logged = resources.some(
            (resource) =>
                resource.resourceType === types.CONSOLE_MESSAGE &&
                resource.arguments?.some(
                    (argument) =>
                        typeof argument === 'string' &&
                        argument.includes('Firefox frontend console'),
                ),
        );
        if (
            !logged ||
            awaited.result !== 42 ||
            value !== '42' ||
            localValue !== 'yes' ||
            !updates.some((update) =>
                update.added?.sessionStorage?.['tuki-debugger://runtime/1']?.includes('firefox'),
            )
        ) {
            throw new Error(JSON.stringify({ logged, awaited, value }));
        }
        return {
            logged,
            awaited: awaited.result,
            storageValue: value,
            localStorageValue: localValue,
            snapshotCensus: census,
        };
    } finally {
        if (snapshotPath) await IOUtils.remove(snapshotPath);
        await commands.destroy();
        await client.close();
    }
})().then(
    (value) => done({ value }),
    (error) => done({ error: String(error), stack: error.stack }),
);
