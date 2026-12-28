import { primordials } from 'tuki:core/primordials';
import {
    dbFor,
    exec,
    query,
    remove,
    write,
    globalStorage,
    localStoragePath,
} from 'tuki:node-sqlite/storage';

const { DOMException, JSONParse, JSONStringify, TypeError } = primordials;

export function inspectStorage(kind: string, method: string, name: string, value: string): string {
    if (method === 'list') {
        return localStoragePath === undefined || localStoragePath === ''
            ? '["sessionStorage"]'
            : '["sessionStorage","localStorage"]';
    }
    if (kind !== 'sessionStorage' && kind !== 'localStorage') {
        throw new DOMException('Unknown storage type', 'NotSupportedError');
    }
    const storage = globalStorage(kind);
    const db = dbFor(storage);
    if (method === 'set') write(db, name, value);
    else if (method === 'rename') {
        const item = JSONParse(value) as [string, string];
        write(db, item[0], item[1], name);
    } else if (method === 'remove') remove(db, name);
    else if (method === 'clear') exec(db, 'DELETE FROM tuki_web_storage');
    else if (method !== 'entries') throw new TypeError('Unknown storage operation');

    const rows = query(db, 'SELECT key, value FROM tuki_web_storage ORDER BY rowid', [], 0);
    // Only quote primitive strings. User-defined toJSON methods on Object or
    // Array prototypes must not execute during inspection.
    let result = '[';
    for (let i = 0; i < rows.length; i++) {
        const row = rows[i];
        if (typeof row.key !== 'string' || typeof row.value !== 'string') {
            throw new TypeError('Storage entries must be strings');
        }
        const key = JSONParse(row.key);
        const value = JSONParse(row.value);
        if (typeof key !== 'string' || typeof value !== 'string') {
            throw new TypeError('Storage entries must be strings');
        }
        if (i > 0) result += ',';
        result += '[' + JSONStringify(key) + ',' + JSONStringify(value) + ']';
    }
    return result + ']';
}
