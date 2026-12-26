import { createRequire } from 'node:module';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { test, assertStrictEquals as equal } from '../../harness/mod.mjs';

test('failed require calls do not retain child modules', () => {
    const directory = mkdtempSync(join(tmpdir(), 'tuki-failed-require-'));
    try {
        writeFileSync(
            join(directory, 'entry.cjs'),
            `module.exports = function (request) {
                const before = module.children.length;
                let error;
                try {
                    require(request);
                } catch (caught) {
                    error = caught;
                }
                return {
                    error,
                    before,
                    after: module.children.length,
                    cached: require.cache[require.resolve(request)] !== undefined,
                };
            };`,
        );
        writeFileSync(join(directory, 'syntax.cjs'), 'const =');
        writeFileSync(join(directory, 'invalid.json'), '{');
        writeFileSync(join(directory, 'evaluation.mjs'), "throw new Error('esm failure');");
        writeFileSync(join(directory, 'evaluation.cjs'), "throw new Error('cjs failure');");
        const load = createRequire(import.meta.url)(join(directory, 'entry.cjs'));
        for (const [request, errorName] of [
            ['./syntax.cjs', 'SyntaxError'],
            ['./invalid.json', 'SyntaxError'],
            ['./evaluation.mjs', 'Error'],
            ['./evaluation.cjs', 'Error'],
        ]) {
            for (let attempt = 0; attempt < 3; attempt++) {
                const result = load(request);
                equal(result.error?.name, errorName);
                equal(result.after, result.before);
                equal(result.cached, false);
            }
        }
    } finally {
        rmSync(directory, { recursive: true, force: true });
    }
});
