# tuki-permissions

Runtime-local capability policies and host-controlled permission prompts. This crate implements the policy independently of the JavaScript engine.

## Responsibilities

- Validate permission descriptors and match category-wide or resource-specific grants and denials.
- Track permission state, with explicit denials taking precedence over grants.
- Distinguish outgoing network connections from listening sockets. The `net` category covers both directions.
- Support host-defined prompts through `PermissionPrompter`, including request metadata and cancellation.
- Construct inherited and restricted child policies.

## Integration

`PermissionsContainer` holds the policy. Use its builder to configure grants, denials and a prompter. `PermissionDescriptor` identifies the capability and optional resource. The runtime and its native operations consult the container when checking access.

```rust
use tuki_permissions::{PermissionDescriptor, PermissionKind, PermissionsContainer};

let read = PermissionDescriptor::category(PermissionKind::Read);
let policy = PermissionsContainer::builder()
    .allow(read.clone())
    .build();

assert!(policy.query(&read).granted());
```

Permissions apply only to operations that consult the policy. They are not an operating-system sandbox and cannot constrain arbitrary native code or subprocesses.

See the [permissions documentation](../../apps/website/content/docs/permissions.mdx) for CLI flags, resource matching, worker policies and Rust embedding.
