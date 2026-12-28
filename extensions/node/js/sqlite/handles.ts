import { primordials } from 'tuki:core/primordials';

const { WeakMap, WeakMapPrototypeGet, WeakMapPrototypeSet, TypeError } = primordials;
const handles = new WeakMap<object, unknown>();

export function registerDatabase(database: object, handle: unknown): void {
    WeakMapPrototypeSet(handles, database, handle);
}

export function databaseHandle(database: object): unknown {
    const handle = WeakMapPrototypeGet(handles, database);
    if (handle === undefined) throw new TypeError('Invalid storage database');
    return handle;
}
