import { primordials } from 'tuki:core/primordials';
import {
    permissionResource,
    queryPermission,
    requestPermission,
    requestPermissionAsync,
    revokePermission,
    sleepAsync,
    sleepSync as nativeSleepSync,
} from 'tuki:runtime/ops';

const { ObjectFreeze, PromiseReject, TypeError } = primordials;

/** Wait asynchronously for a finite number of milliseconds, rounded down. */
export function sleep(milliseconds: number): Promise<void> {
    try {
        return sleepAsync(milliseconds);
    } catch (error) {
        return PromiseReject(error);
    }
}

/** Block this runtime thread for a finite number of milliseconds, rounded down. */
export function sleepSync(milliseconds: number): void {
    nativeSleepSync(milliseconds);
}

export type PermissionDescriptor =
    | { name: 'read' | 'write' | 'ffi' | 'addons' | 'import'; path?: string }
    | { name: 'run'; command?: string }
    | { name: 'env'; variable?: string }
    | { name: 'net' | 'net-connect' | 'net-listen'; host?: string }
    | { name: 'sys'; kind?: string }
    | { name: 'worker' | 'inspector' };

export interface PermissionStatus {
    readonly state: 'granted' | 'denied' | 'prompt';
    readonly partial: boolean;
}

function argumentsFor(
    descriptor: PermissionDescriptor,
): [PermissionDescriptor['name'], string | undefined] {
    if (descriptor === null || typeof descriptor !== 'object') {
        throw new TypeError('Expected a permission descriptor');
    }

    const name = descriptor.name;
    let resource: string | undefined;
    switch (name) {
        case 'read':
        case 'write':
        case 'ffi':
        case 'addons':
        case 'import':
            resource = descriptor.path;
            break;
        case 'run':
            resource = descriptor.command;
            break;
        case 'net':
        case 'net-connect':
        case 'net-listen':
            resource = descriptor.host;
            break;
        case 'env':
            resource = descriptor.variable;
            break;
        case 'sys':
            resource = descriptor.kind;
            break;
        case 'worker':
        case 'inspector':
            break;
        default:
            throw new TypeError('Unknown permission name');
    }

    if (resource !== undefined && typeof resource !== 'string') {
        throw new TypeError('Expected a permission resource string');
    }

    return [name, resource === undefined ? undefined : permissionResource(name, resource)];
}

function liveStatus(name: string, resource?: string): PermissionStatus {
    // Keep the validated descriptor, not the caller's mutable object.
    return ObjectFreeze({
        get state() {
            return queryPermission(name, resource).state;
        },
        get partial() {
            return queryPermission(name, resource).partial;
        },
    });
}

function operation(fn: typeof queryPermission, descriptor: PermissionDescriptor): PermissionStatus {
    const args = argumentsFor(descriptor);
    fn(args[0], args[1]);
    return liveStatus(args[0], args[1]);
}

export const permissions = ObjectFreeze({
    querySync(descriptor: PermissionDescriptor): PermissionStatus {
        return operation(queryPermission, descriptor);
    },
    async query(descriptor: PermissionDescriptor): Promise<PermissionStatus> {
        return operation(queryPermission, descriptor);
    },
    requestSync(descriptor: PermissionDescriptor): PermissionStatus {
        return operation(requestPermission, descriptor);
    },
    async request(descriptor: PermissionDescriptor): Promise<PermissionStatus> {
        const args = argumentsFor(descriptor);
        await requestPermissionAsync(args[0], args[1]);
        return liveStatus(args[0], args[1]);
    },
    revokeSync(descriptor: PermissionDescriptor): PermissionStatus {
        return operation(revokePermission, descriptor);
    },
    async revoke(descriptor: PermissionDescriptor): Promise<PermissionStatus> {
        return operation(revokePermission, descriptor);
    },
});

const Tuki = ObjectFreeze({ permissions, sleep, sleepSync });

export default Tuki;
