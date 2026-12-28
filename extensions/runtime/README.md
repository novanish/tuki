# tuki-runtime-api

Tuki-specific JavaScript and TypeScript APIs exposed through the `tuki:runtime` built-in module.

## API

```ts
import Tuki from 'tuki:runtime';

await Tuki.sleep(100);
const status = await Tuki.permissions.query({ name: 'read', path: './data' });
```

- `sleep(milliseconds)` waits asynchronously using the core timer scheduler.
- `sleepSync(milliseconds)` blocks the runtime thread until the duration elapses.
- `permissions` exposes `query`, `request` and `revoke`, with synchronous counterparts `querySync`, `requestSync` and `revokeSync`.

Sleep durations must be finite numbers between 0 and 2147483647 milliseconds. Fractional durations are rounded down. The asynchronous API rejects invalid durations, while the synchronous API throws.

Permission status objects expose live `state` and `partial` properties. Requests consult the host's permission policy and cannot override explicit denials. The asynchronous request operation runs blocking prompt work off the runtime thread.

The module also exports `sleep`, `sleepSync` and `permissions` individually, along with the TypeScript types `PermissionDescriptor` and `PermissionStatus`.

## Integration

Runtime extension name: `runtime`. The standard runtime always registers this extension, independently of optional API features. Embedders using the core builder can register `tuki_runtime_api::init()` explicitly.

The extension uses core scheduling and permission APIs and does not require the Node.js extension. See [tuki-permissions](../../crates/tuki-permissions) for the underlying policy implementation and the [permissions documentation](../../apps/website/content/docs/permissions.mdx) for user-facing configuration and limitations.
