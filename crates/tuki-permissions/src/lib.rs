//! Runtime-local capability rules and host-controlled permission prompts.
//!
//! A container checks capabilities only at operations that consult it. It is not
//! an operating-system sandbox. In particular, native code and subprocesses can
//! execute outside of this policy.

use std::{
    cell::Cell,
    fmt, io,
    path::{Component, Path, PathBuf},
    sync::{Arc, Condvar, Mutex, MutexGuard},
};

mod cancellation;
pub use cancellation::{CancellationRegistration, PromptCancellation, PromptScope};

/// Serializes path authorization and path mutation by restricted Tuki runtimes.
/// This is not protection against other host code or external processes.
pub static PATH_GATE: Mutex<()> = Mutex::new(());

thread_local! {
    // Covers all policies on this thread, including independent policies sharing
    // a custom prompter. Other threads still serialize through their policy gate.
    static PROMPT_ACTIVE: Cell<bool> = const { Cell::new(false) };
}

struct PromptGuard;

impl PromptGuard {
    fn enter() -> Option<Self> {
        PROMPT_ACTIVE.with(|active| {
            if active.get() {
                return None;
            }

            active.set(true);
            Some(Self)
        })
    }
}

impl Drop for PromptGuard {
    fn drop(&mut self) {
        PROMPT_ACTIVE.with(|active| active.set(false));
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PermissionKind {
    Read,
    Write,
    Net,
    NetConnect,
    NetListen,
    Env,
    Run,
    Sys,
    Ffi,
    Addons,
    Worker,
    Import,
    Inspector,
}

impl PermissionKind {
    pub const ALL: [Self; 13] = [
        Self::Read,
        Self::Write,
        Self::Net,
        Self::NetConnect,
        Self::NetListen,
        Self::Env,
        Self::Run,
        Self::Sys,
        Self::Ffi,
        Self::Addons,
        Self::Worker,
        Self::Import,
        Self::Inspector,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Read => "read",
            Self::Write => "write",
            Self::Net => "net",
            Self::NetConnect => "net-connect",
            Self::NetListen => "net-listen",
            Self::Env => "env",
            Self::Run => "run",
            Self::Sys => "sys",
            Self::Ffi => "ffi",
            Self::Addons => "addons",
            Self::Worker => "worker",
            Self::Import => "import",
            Self::Inspector => "inspector",
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }
}

/// Whether a filesystem operation follows the final symlink or works on its
/// directory entry. Both modes resolve intermediate symlinks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PathAccess {
    Follow,
    Entry,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Resource {
    Path {
        lexical: PathBuf,
        resolved: PathBuf,
        entry: PathBuf,
    },
    Net {
        host: String,
        port: Option<u16>,
    },
    Name(String),
}

/// A category or a resource within a category. Construction validates the
/// resource and resolves relative paths against the supplied working directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PermissionDescriptor {
    kind: PermissionKind,
    resource: Option<Resource>,
}

impl PermissionDescriptor {
    pub const fn category(kind: PermissionKind) -> Self {
        Self {
            kind,
            resource: None,
        }
    }

    pub fn new(kind: PermissionKind, resource: &str) -> io::Result<Self> {
        Self::new_with_base(kind, resource, None, PathAccess::Follow)
    }

    pub fn new_at(kind: PermissionKind, resource: &str, base: &Path) -> io::Result<Self> {
        Self::new_with_base(kind, resource, Some(base), PathAccess::Follow)
    }

    /// Construct a descriptor for a specific filesystem access mode.
    pub fn new_path(kind: PermissionKind, resource: &str, access: PathAccess) -> io::Result<Self> {
        Self::new_with_base(kind, resource, None, access)
    }

    /// Deny a path even if the final entry is a dangling or looping symlink.
    /// Normal following descriptors still fail closed on unresolvable links.
    pub fn new_denial_at(kind: PermissionKind, resource: &str, base: &Path) -> io::Result<Self> {
        Self::new_denial_with_base(kind, resource, Some(base))
    }

    pub fn new_denial(kind: PermissionKind, resource: &str) -> io::Result<Self> {
        Self::new_denial_with_base(kind, resource, None)
    }

    fn new_denial_with_base(
        kind: PermissionKind,
        resource: &str,
        base: Option<&Path>,
    ) -> io::Result<Self> {
        Self::new_with_base(kind, resource, base, PathAccess::Follow).or_else(|error| {
            if !matches!(kind, PermissionKind::Read | PermissionKind::Write) {
                return Err(error);
            }
            let descriptor = Self::new_with_base(kind, resource, base, PathAccess::Entry)?;
            if let Some(Resource::Path { entry, .. }) = &descriptor.resource
                && entry
                    .symlink_metadata()
                    .is_ok_and(|metadata| metadata.is_symlink())
            {
                return Ok(descriptor);
            }
            Err(error)
        })
    }

    fn new_with_base(
        kind: PermissionKind,
        resource: &str,
        base: Option<&Path>,
        access: PathAccess,
    ) -> io::Result<Self> {
        use PermissionKind::*;
        if resource.is_empty() || resource.contains('\0') {
            return Err(invalid("Empty permission resource or embedded NUL"));
        }

        let resource = match kind {
            Read | Write | Run | Ffi | Addons | Import => {
                let path = Path::new(resource);
                let path = if path.is_absolute() {
                    path.to_path_buf()
                } else if let Some(base) = base {
                    base.join(path)
                } else {
                    std::env::current_dir()?.join(path)
                };
                if !path.is_absolute() {
                    return Err(invalid("Permission base must be an absolute path"));
                }
                let entry = resolve_entry(&path)?;
                let resolved = match access {
                    PathAccess::Follow => resolve_path(&path)?,
                    PathAccess::Entry => entry.clone(),
                };
                Resource::Path {
                    lexical: normalize(&path),
                    resolved,
                    entry,
                }
            }
            Net | NetConnect | NetListen => parse_net(resource)?,
            Env => Resource::Name(if cfg!(windows) {
                resource.to_uppercase()
            } else {
                resource.into()
            }),
            Sys => Resource::Name(resource.into()),
            Worker | Inspector => return Err(invalid("Permission does not accept a resource")),
        };

        Ok(Self {
            kind,
            resource: Some(resource),
        })
    }

    pub fn kind(&self) -> PermissionKind {
        self.kind
    }

    pub fn resource(&self) -> Option<String> {
        match self.resource.as_ref()? {
            Resource::Path { lexical, .. } => Some(lexical.to_string_lossy().into_owned()),
            Resource::Name(name) => Some(name.clone()),
            Resource::Net { host, port: None } => Some(host.clone()),
            Resource::Net {
                host,
                port: Some(port),
            } if host.contains(':') => Some(format!("[{host}]:{port}")),
            Resource::Net {
                host,
                port: Some(port),
            } => Some(format!("{host}:{port}")),
        }
    }

    fn directions(&self) -> Vec<Self> {
        if self.kind == PermissionKind::Net {
            [PermissionKind::NetConnect, PermissionKind::NetListen]
                .map(|kind| Self {
                    kind,
                    resource: self.resource.clone(),
                })
                .to_vec()
        } else {
            vec![self.clone()]
        }
    }

    /// True when this rule covers the requested resource. File rules allow
    /// descendants, not arbitrary string prefixes. Deny rules also match the
    /// lexical path and canonical entry so that an explicitly denied symlink
    /// remains denied even when reached through a different parent alias.
    fn covers(&self, other: &Self, deny: bool) -> bool {
        if self.kind != other.kind {
            return false;
        }
        match (&self.resource, &other.resource) {
            (None, _) => true,
            (
                Some(Resource::Path {
                    lexical: a,
                    resolved: ar,
                    entry: ae,
                }),
                Some(Resource::Path {
                    lexical: b,
                    resolved: br,
                    entry: be,
                }),
            ) => {
                br.starts_with(ar)
                    || (deny
                        && (deny_path_prefix(br, ar)
                            || deny_path_prefix(b, a)
                            || deny_path_prefix(be, ae)))
            }
            (
                Some(Resource::Net { host: a, port: ap }),
                Some(Resource::Net { host: b, port: bp }),
            ) => (a.is_empty() || a == b) && (ap.is_none() || ap == bp),
            (Some(Resource::Name(a)), Some(Resource::Name(b))) => a == b,
            _ => false,
        }
    }

    fn intersects_denial(&self, request: &Self) -> bool {
        if self.kind == PermissionKind::NetListen
            && request.kind == self.kind
            && let Some(Resource::Net { host, port }) = &request.resource
        {
            // A wildcard bind exposes all interfaces (including IPv4 on
            // dual-stack IPv6 sockets). Port zero may choose any port.
            let scope = Self {
                kind: request.kind,
                resource: Some(Resource::Net {
                    host: if is_wildcard(host) {
                        String::new()
                    } else {
                        host.clone()
                    },
                    port: if *port == Some(0) { None } else { *port },
                }),
            };
            return self.overlaps(&scope);
        }
        self.overlaps(request)
    }

    fn overlaps(&self, other: &Self) -> bool {
        if self.kind != other.kind {
            return false;
        }
        if let (
            Some(Resource::Net { host: a, port: ap }),
            Some(Resource::Net { host: b, port: bp }),
        ) = (&self.resource, &other.resource)
        {
            let hosts_overlap = a == b || a.is_empty() || b.is_empty();
            let ports_overlap = ap.is_none() || bp.is_none() || ap == bp;
            return hosts_overlap && ports_overlap;
        }
        self.covers(other, true) || other.covers(self, true)
    }
}

impl fmt::Display for PermissionDescriptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.kind.as_str())?;
        match &self.resource {
            None => Ok(()),
            Some(Resource::Path { lexical, .. }) => write!(f, " access to {}", lexical.display()),
            Some(Resource::Name(name)) => write!(f, " access to {name}"),
            Some(Resource::Net { host, port: None }) => write!(f, " access to {host}"),
            Some(Resource::Net {
                host,
                port: Some(port),
            }) if host.contains(':') => write!(f, " access to [{host}]:{port}"),
            Some(Resource::Net {
                host,
                port: Some(port),
            }) => write!(f, " access to {host}:{port}"),
        }
    }
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

// On Windows existing paths are normalized by the filesystem, but a rule
// can name an entry before it exists. Do not let alternate casing bypass a
// denial. This deliberately does not broaden grants on case-sensitive volumes.
#[cfg(windows)]
fn deny_path_prefix(path: &Path, prefix: &Path) -> bool {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Globalization::CompareStringOrdinal;

    let mut components = path.components();
    prefix.components().all(|expected| {
        let Some(actual) = components.next() else {
            return false;
        };
        let left: Vec<u16> = actual.as_os_str().encode_wide().collect();
        let right: Vec<u16> = expected.as_os_str().encode_wide().collect();
        // SAFETY: both buffers are valid for their supplied lengths.
        unsafe {
            CompareStringOrdinal(
                left.as_ptr(),
                left.len() as i32,
                right.as_ptr(),
                right.len() as i32,
                1,
            ) == 2
        }
    })
}

#[cfg(target_os = "macos")]
fn deny_path_prefix(path: &Path, prefix: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;

    if path.starts_with(prefix) {
        return true;
    }
    let mut components = path.components();
    if prefix.components().all(|expected| {
        components.next().is_some_and(|actual| {
            actual.as_os_str().to_string_lossy().to_lowercase()
                == expected.as_os_str().to_string_lossy().to_lowercase()
        })
    }) {
        // Deny alternate case spellings even if the entry does not exist yet.
        return true;
    }
    // macOS volumes may also treat canonically equivalent Unicode names as
    // identical. For existing entries let the filesystem resolve the aliases,
    // without following the final symlink. Never use this to broaden grants.
    let count = prefix.components().count();
    path.ancestors()
        .find(|candidate| candidate.components().count() == count)
        .is_some_and(|candidate| {
            matches!(
                (candidate.symlink_metadata(), prefix.symlink_metadata()),
                (Ok(a), Ok(b)) if a.dev() == b.dev() && a.ino() == b.ino()
            )
        })
}

#[cfg(not(any(windows, target_os = "macos")))]
fn deny_path_prefix(path: &Path, prefix: &Path) -> bool {
    path.starts_with(prefix)
}

/// A trailing slash or dot can cause an otherwise non-following syscall to
/// traverse a symlink. Such operations must authorize both identities.
pub fn entry_may_follow(path: &str) -> bool {
    #[cfg(windows)]
    let separator = |c| c == '/' || c == '\\';
    #[cfg(not(windows))]
    let separator = |c| c == '/';
    path.ends_with(separator)
        || path
            .strip_suffix('.')
            .is_some_and(|prefix| prefix.ends_with(separator))
}

// Resolve the containing directory, not the target of the final symlink.
// A missing final entry can still be created if its containing path is allowed.
fn resolve_entry(path: &Path) -> io::Result<PathBuf> {
    let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
        return resolve_path(path);
    };
    let entry = resolve_path(parent)?.join(name);
    #[cfg(windows)]
    {
        // Strip terminal separators/dots that could follow a reparse point.
        // Keep the original parent namespace so Win32 name normalization
        // matches the actual operation (including non-verbatim paths).
        match canonicalize_entry(&parent.join(name)) {
            Ok(path) => return Ok(path),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(entry)
}

#[cfg(windows)]
fn canonicalize_entry(path: &Path) -> io::Result<PathBuf> {
    use std::os::windows::{ffi::OsStringExt, fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::Storage::FileSystem::{
        FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, GetFinalPathNameByHandleW,
    };

    // Opening the reparse point itself preserves the link identity, including
    // the actual filename (rather than an alternate case or short name).
    let file = std::fs::OpenOptions::new()
        .access_mode(0)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)?;
    let mut buffer = vec![0u16; 256];
    loop {
        // SAFETY: the file and writable buffer remain live during the call.
        let length = unsafe {
            GetFinalPathNameByHandleW(
                file.as_raw_handle(),
                buffer.as_mut_ptr(),
                buffer.len() as u32,
                0,
            )
        } as usize;
        if length == 0 {
            return Err(io::Error::last_os_error());
        }
        if length < buffer.len() {
            return Ok(PathBuf::from(std::ffi::OsString::from_wide(
                &buffer[..length],
            )));
        }
        buffer.resize(length + 1, 0);
    }
}

// Resolve existing symlinks before matching a permission. For a new file, use
// the closest existing ancestor. Do not silently treat dangling symlinks as
// nonexistent files. Call sites still need to guard against symlink races.
fn resolve_path(path: &Path) -> io::Result<PathBuf> {
    match path.canonicalize() {
        Ok(path) => Ok(path),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            match path.symlink_metadata() {
                Ok(_) => return Err(error),
                Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                Err(e) => return Err(e),
            }
            let parent = path.parent().ok_or(error)?;
            let name = path
                .file_name()
                .ok_or_else(|| invalid("Cannot resolve permission path"))?;
            Ok(resolve_path(parent)?.join(name))
        }
        Err(error) => Err(error),
    }
}

fn is_wildcard(host: &str) -> bool {
    host == "0.0.0.0" || host == "::"
}

fn parse_net(text: &str) -> io::Result<Resource> {
    // IPv6 without a port is accepted; bracket it when specifying a port.
    let (host, port) = if let Some(rest) = text.strip_prefix('[') {
        let (host, suffix) = rest
            .split_once(']')
            .ok_or_else(|| invalid("Invalid IPv6 host"))?;
        if host.parse::<std::net::Ipv6Addr>().is_err() {
            return Err(invalid("Invalid IPv6 host"));
        }
        let port = if suffix.is_empty() {
            None
        } else {
            Some(
                suffix
                    .strip_prefix(':')
                    .ok_or_else(|| invalid("Invalid network port"))?,
            )
        };
        (host, port)
    } else if text.parse::<std::net::Ipv6Addr>().is_ok() {
        (text, None)
    } else if let Some((host, port)) = text.split_once(':') {
        (host, Some(port))
    } else {
        (text, None)
    };
    let host = host.trim_end_matches('.');
    if (host.is_empty() && (!text.starts_with(':') || port.is_none()))
        || host.contains(['/', '\\', '@', '?', '#', '*'])
        || host.chars().any(char::is_whitespace)
    {
        return Err(invalid("Invalid network host"));
    }
    let host = host.parse::<std::net::IpAddr>().map_or_else(
        |_| host.to_ascii_lowercase(),
        |ip| ip.to_canonical().to_string(),
    );
    let port = port
        .map(|port| {
            port.parse::<u16>()
                .map_err(|_| invalid("Invalid network port"))
        })
        .transpose()?;
    Ok(Resource::Net { host, port })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionState {
    Granted,
    Denied,
    Prompt,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PermissionStatus {
    pub state: PermissionState,
    /// The descriptor overlaps an explicitly denied resource. It cannot be used
    /// to authorize an operation on the entire descriptor.
    pub partial: bool,
}

impl PermissionStatus {
    const fn new(state: PermissionState, partial: bool) -> Self {
        Self { state, partial }
    }

    pub fn granted(self) -> bool {
        self.state == PermissionState::Granted && !self.partial
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PermissionDecision {
    Allow,
    AllowAll,
    Deny,
    DenyAll,
}

#[derive(Debug, Clone)]
pub struct PermissionFrame {
    pub file: Option<String>,
    pub function: Option<String>,
    pub line: Option<u32>,
    pub column: Option<u32>,
}

#[derive(Debug, Clone)]
pub struct PermissionRequest {
    pub cancellation: PromptCancellation,
    pub runtime_id: Option<u64>,
    pub worker_id: Option<u32>,
    pub descriptor: PermissionDescriptor,
    pub api_name: Option<String>,
    pub stack: Vec<PermissionFrame>,
}

/// Trusted origin information, collected independently of CLI presentation.
#[derive(Debug, Clone, Default)]
pub struct PermissionOrigin {
    pub cancellation: PromptCancellation,
    pub api_name: Option<String>,
    pub stack: Vec<PermissionFrame>,
    pub runtime_id: Option<u64>,
    pub worker_id: Option<u32>,
}

impl From<(Option<String>, Vec<PermissionFrame>)> for PermissionOrigin {
    fn from((api_name, stack): (Option<String>, Vec<PermissionFrame>)) -> Self {
        Self {
            api_name,
            stack,
            ..Self::default()
        }
    }
}

/// The host owns the prompt UI. Called without the policy lock held. A prompter
/// may be shared by independent policies and needs to serialize its own UI.
/// Prompts for one policy are serialized. Recursive requests may use existing
/// grants, but requests requiring another decision fail closed without prompting.
pub trait PermissionPrompter: Send + Sync {
    fn prompt(&self, request: &PermissionRequest) -> PermissionDecision;
}

#[derive(Debug)]
pub struct PermissionDenied(pub PermissionDescriptor);

impl fmt::Display for PermissionDenied {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Requires {}", self.0)
    }
}
impl std::error::Error for PermissionDenied {}

#[derive(Default, Clone)]
struct Policy {
    allow: Vec<PermissionDescriptor>,
    deny: Vec<PermissionDescriptor>,
    revision: u64,
}

struct Inner {
    policy: Mutex<Policy>,
    prompter: Option<Arc<dyn PermissionPrompter>>,
    prompt_gate: Mutex<bool>,
    prompt_changed: Condvar,
    parent: Option<PermissionsContainer>,
    enabled: bool,
}

struct PromptGate<'a>(&'a Inner);

impl Drop for PromptGate<'_> {
    fn drop(&mut self) {
        *self
            .0
            .prompt_gate
            .lock()
            .unwrap_or_else(|error| error.into_inner()) = false;
        self.0.prompt_changed.notify_all();
    }
}

/// One runtime's mutable policy. Cloning the container shares decisions with
/// that runtime; constructing a new container creates an independent policy.
#[derive(Clone)]
pub struct PermissionsContainer {
    inner: Arc<Inner>,
}

impl Default for PermissionsContainer {
    fn default() -> Self {
        Self {
            inner: Arc::new(Inner {
                policy: Mutex::new(Policy::default()),
                prompter: None,
                prompt_gate: Mutex::new(false),
                prompt_changed: Condvar::new(),
                parent: None,
                enabled: false,
            }),
        }
    }
}

impl PermissionsContainer {
    pub fn allow_all() -> Self {
        Self::builder().allow_all().build()
    }

    pub fn is_enabled(&self) -> bool {
        self.inner.enabled
    }

    pub fn builder() -> PermissionsBuilder {
        PermissionsBuilder::default()
    }

    fn lock(&self) -> MutexGuard<'_, Policy> {
        self.inner
            .policy
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }

    fn status(&self, policy: &Policy, descriptor: &PermissionDescriptor) -> PermissionStatus {
        use PermissionState::*;
        if policy.deny.iter().any(|rule| rule.covers(descriptor, true)) {
            return PermissionStatus::new(Denied, false);
        }
        let partial = policy
            .deny
            .iter()
            .any(|rule| rule.intersects_denial(descriptor));
        if policy
            .allow
            .iter()
            .any(|rule| rule.covers(descriptor, false))
        {
            PermissionStatus::new(Granted, partial)
        } else if self.inner.prompter.is_some() {
            PermissionStatus::new(Prompt, partial)
        } else {
            PermissionStatus::new(Denied, partial)
        }
    }

    /// Test whether a resolved address intersects an explicit denial, without
    /// requiring an additional grant for an address resolved from an allowed host.
    pub fn explicitly_denies(&self, descriptor: &PermissionDescriptor) -> bool {
        if !self.is_enabled() {
            return false;
        }
        if descriptor.kind == PermissionKind::Net {
            return descriptor
                .directions()
                .iter()
                .any(|d| self.explicitly_denies(d));
        }
        self.lock()
            .deny
            .iter()
            .any(|rule| rule.intersects_denial(descriptor))
            || self
                .inner
                .parent
                .as_ref()
                .is_some_and(|parent| parent.explicitly_denies(descriptor))
    }

    /// A query never prompts or mutates the policy.
    pub fn query(&self, descriptor: &PermissionDescriptor) -> PermissionStatus {
        if !self.is_enabled() {
            return PermissionStatus::new(PermissionState::Granted, false);
        }
        if descriptor.kind == PermissionKind::Net {
            let directions = descriptor.directions();
            let connect = self.query(&directions[0]);
            let listen = self.query(&directions[1]);
            let state = if connect.state == listen.state {
                connect.state
            } else if connect.state == PermissionState::Prompt
                || listen.state == PermissionState::Prompt
            {
                PermissionState::Prompt
            } else {
                PermissionState::Denied
            };
            return PermissionStatus::new(
                state,
                connect.partial || listen.partial || connect.state != listen.state,
            );
        }
        let local = self.status(&self.lock(), descriptor);
        let Some(parent) = &self.inner.parent else {
            return local;
        };
        if local.state == PermissionState::Denied {
            return local;
        }
        let parent = parent.query(descriptor);
        PermissionStatus::new(parent.state, local.partial || parent.partial)
    }

    /// Inherit the parent's live authorization ceiling with independent local
    /// revocations. Prompts still belong to the parent policy and its host.
    pub fn inherit(&self) -> Self {
        if !self.is_enabled() {
            return Self::default();
        }
        let policy = PermissionsBuilder::default().allow_all().policy;
        Self {
            inner: Arc::new(Inner {
                policy: Mutex::new(policy),
                prompter: None,
                prompt_gate: Mutex::new(false),
                prompt_changed: Condvar::new(),
                parent: Some(self.clone()),
                enabled: true,
            }),
        }
    }

    /// Whether an entire category is usable, ignoring neither denied subtrees
    /// nor scoped grants. A native op can use this before resource normalization.
    pub fn allows_all(&self, kind: PermissionKind) -> bool {
        self.query(&PermissionDescriptor::category(kind)).granted()
    }

    /// Ask the host to authorize a resource. Stack capture is deferred until a
    /// prompt is actually required. Explicit denial always overrides a grant.
    pub fn request(
        &self,
        descriptor: &PermissionDescriptor,
        context: impl FnOnce() -> (Option<String>, Vec<PermissionFrame>),
    ) -> PermissionStatus {
        self.request_with_metadata(descriptor, || context().into())
    }

    pub fn request_with_metadata(
        &self,
        descriptor: &PermissionDescriptor,
        context: impl FnOnce() -> PermissionOrigin,
    ) -> PermissionStatus {
        if descriptor.kind == PermissionKind::Net {
            let mut context = Some(context);
            let mut origin = None;
            for direction in descriptor.directions() {
                self.request_single(&direction, || {
                    if let Some(context) = context.take() {
                        origin = Some(context());
                    }
                    origin.clone().unwrap_or_default()
                });
            }
            return self.query(descriptor);
        }
        self.request_single(descriptor, context)
    }

    fn request_single(
        &self,
        descriptor: &PermissionDescriptor,
        context: impl FnOnce() -> PermissionOrigin,
    ) -> PermissionStatus {
        let status = self.query(descriptor);
        if status.state != PermissionState::Prompt {
            return status;
        }

        if let Some(parent) = &self.inner.parent {
            parent.request_single(descriptor, context);
            return self.query(descriptor);
        }
        let Some(prompter) = &self.inner.prompter else {
            return status;
        };

        // Enter before either the serialization lock or host-supplied context
        // collection. Both may otherwise re-enter a permission decision.
        let Some(_prompt) = PromptGuard::enter() else {
            return PermissionStatus::new(PermissionState::Denied, status.partial);
        };

        // A waiting worker must recheck after the previous prompt settles.
        // Never hold the policy lock while invoking host code.
        let origin = context();
        let inner = self.inner.clone();
        let _cancelled = origin.cancellation.on_cancel(move || {
            let _gate = inner
                .prompt_gate
                .lock()
                .unwrap_or_else(|error| error.into_inner());
            inner.prompt_changed.notify_all();
        });
        let mut gate = self
            .inner
            .prompt_gate
            .lock()
            .unwrap_or_else(|error| error.into_inner());
        while *gate && !origin.cancellation.is_cancelled() {
            gate = self
                .inner
                .prompt_changed
                .wait(gate)
                .unwrap_or_else(|error| error.into_inner());
        }
        if origin.cancellation.is_cancelled() {
            return PermissionStatus::new(PermissionState::Denied, status.partial);
        }
        *gate = true;
        drop(gate);
        let _gate = PromptGate(&self.inner);
        let status = self.query(descriptor);
        if status.state != PermissionState::Prompt {
            return status;
        }
        let revision = self.lock().revision;
        let decision = prompter.prompt(&PermissionRequest {
            cancellation: origin.cancellation.clone(),
            descriptor: descriptor.clone(),
            api_name: origin.api_name,
            stack: origin.stack,
            runtime_id: origin.runtime_id,
            worker_id: origin.worker_id,
        });

        let mut policy = self.lock();
        if origin.cancellation.is_cancelled() {
            return PermissionStatus::new(PermissionState::Denied, status.partial);
        }
        // Another thread may have decided while the host was prompting.
        let status = self.status(&policy, descriptor);
        if (status.state != PermissionState::Prompt || policy.revision != revision)
            && matches!(
                decision,
                PermissionDecision::Allow | PermissionDecision::AllowAll
            )
        {
            return status;
        }
        match decision {
            PermissionDecision::Allow => policy.allow.push(descriptor.clone()),
            PermissionDecision::AllowAll => policy
                .allow
                .push(PermissionDescriptor::category(descriptor.kind)),
            PermissionDecision::Deny => policy.deny.push(descriptor.clone()),
            PermissionDecision::DenyAll => policy
                .deny
                .push(PermissionDescriptor::category(descriptor.kind)),
        }

        self.status(&policy, descriptor)
    }

    pub fn check(
        &self,
        descriptor: &PermissionDescriptor,
        context: impl FnOnce() -> (Option<String>, Vec<PermissionFrame>),
    ) -> Result<(), PermissionDenied> {
        if self.request(descriptor, context).granted() {
            Ok(())
        } else {
            Err(PermissionDenied(descriptor.clone()))
        }
    }

    /// Irreversibly deny a capability in this container. Unlike revoke, a
    /// subsequent request cannot prompt to restore it.
    pub fn drop_permission(&self, descriptor: &PermissionDescriptor) {
        if self.is_enabled() {
            let mut policy = self.lock();
            for descriptor in descriptor.directions() {
                if !policy
                    .deny
                    .iter()
                    .any(|rule| rule.covers(&descriptor, true))
                {
                    policy.deny.push(descriptor);
                }
            }
        }
    }

    /// Revocation removes overlapping grants. It does not remove explicit
    /// denials, so code cannot use revoke/request to erase the host's policy.
    pub fn revoke(&self, descriptor: &PermissionDescriptor) -> PermissionStatus {
        let mut policy = self.lock();
        policy.revision = policy.revision.wrapping_add(1);
        let directions = descriptor.directions();
        policy
            .allow
            .retain(|rule| !directions.iter().any(|d| rule.overlaps(d)));
        drop(policy);
        self.query(descriptor)
    }
}

#[derive(Default)]
pub struct PermissionsBuilder {
    policy: Policy,
    prompter: Option<Arc<dyn PermissionPrompter>>,
}

impl PermissionsBuilder {
    pub fn allow(mut self, descriptor: PermissionDescriptor) -> Self {
        self.policy.allow.extend(descriptor.directions());
        self
    }

    pub fn deny(mut self, descriptor: PermissionDescriptor) -> Self {
        self.policy.deny.extend(descriptor.directions());
        self
    }

    pub fn allow_all(mut self) -> Self {
        self.policy.allow.extend(
            PermissionKind::ALL
                .into_iter()
                .filter(|kind| *kind != PermissionKind::Net)
                .map(PermissionDescriptor::category),
        );
        self
    }

    pub fn deny_all(mut self) -> Self {
        self.policy.deny.extend(
            PermissionKind::ALL
                .into_iter()
                .filter(|kind| *kind != PermissionKind::Net)
                .map(PermissionDescriptor::category),
        );
        self
    }

    pub fn prompter(mut self, prompter: impl PermissionPrompter + 'static) -> Self {
        self.prompter = Some(Arc::new(prompter));
        self
    }

    /// Derive a restricted child policy from grants the parent already has.
    /// Child configuration cannot trigger a prompt or expand the parent's
    /// authority. The live ceiling also applies after the worker starts.
    pub fn build_child(
        self,
        parent: &PermissionsContainer,
    ) -> Result<PermissionsContainer, PermissionDenied> {
        for descriptor in &self.policy.allow {
            if !parent.query(descriptor).granted() {
                return Err(PermissionDenied(descriptor.clone()));
            }
        }
        Ok(PermissionsContainer {
            inner: Arc::new(Inner {
                policy: Mutex::new(self.policy),
                prompter: None,
                prompt_gate: Mutex::new(false),
                prompt_changed: Condvar::new(),
                parent: Some(parent.clone()),
                enabled: true,
            }),
        })
    }

    pub fn build(self) -> PermissionsContainer {
        PermissionsContainer {
            inner: Arc::new(Inner {
                policy: Mutex::new(self.policy),
                prompter: self.prompter,
                prompt_gate: Mutex::new(false),
                prompt_changed: Condvar::new(),
                parent: None,
                enabled: true,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn desc(kind: PermissionKind, value: &str) -> PermissionDescriptor {
        PermissionDescriptor::new(kind, value).unwrap()
    }

    struct Prompter(Arc<AtomicUsize>);
    impl PermissionPrompter for Prompter {
        fn prompt(&self, request: &PermissionRequest) -> PermissionDecision {
            assert_eq!(request.descriptor.kind(), PermissionKind::Env);
            self.0.fetch_add(1, Ordering::Relaxed);
            PermissionDecision::Allow
        }
    }

    #[test]
    fn deny_precedes_allow_and_partial_is_not_authorization() {
        let secret = desc(PermissionKind::Env, "SECRET");
        let other = desc(PermissionKind::Env, "PUBLIC");
        let permissions = PermissionsContainer::builder()
            .deny(secret.clone())
            .allow_all()
            .build();
        assert_eq!(permissions.query(&secret).state, PermissionState::Denied);
        assert!(permissions.query(&other).granted());
        assert!(
            permissions
                .query(&PermissionDescriptor::category(PermissionKind::Env))
                .partial
        );
        assert!(!permissions.allows_all(PermissionKind::Env));
    }

    #[test]
    fn prompts_are_lazy_and_recorded() {
        let calls = Arc::new(AtomicUsize::new(0));
        let permissions = PermissionsContainer::builder()
            .prompter(Prompter(calls.clone()))
            .build();
        let env = desc(PermissionKind::Env, "KEY");
        assert_eq!(permissions.query(&env).state, PermissionState::Prompt);
        assert_eq!(calls.load(Ordering::Relaxed), 0);
        assert!(permissions.request(&env, || (None, vec![])).granted());
        assert!(
            permissions
                .request(&env, || panic!("already granted"))
                .granted()
        );
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        assert_eq!(permissions.revoke(&env).state, PermissionState::Prompt);
        assert_eq!(
            PermissionsContainer::builder().build().query(&env).state,
            PermissionState::Denied
        );
    }

    #[test]
    fn simultaneous_worker_requests_prompt_once() {
        let calls = Arc::new(AtomicUsize::new(0));
        let policy = PermissionsContainer::builder()
            .prompter(Prompter(calls.clone()))
            .build();
        let start = Arc::new(std::sync::Barrier::new(8));
        std::thread::scope(|scope| {
            for _ in 0..8 {
                let child = policy.inherit();
                let start = start.clone();
                scope.spawn(move || {
                    start.wait();
                    assert!(
                        child
                            .request(&desc(PermissionKind::Env, "KEY"), || (None, vec![]))
                            .granted()
                    );
                });
            }
        });
        assert_eq!(calls.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn recursive_prompts_fail_closed_across_shared_and_independent_policies() {
        struct RecursivePrompt {
            policies: Arc<Mutex<Vec<PermissionsContainer>>>,
        }

        impl PermissionPrompter for RecursivePrompt {
            fn prompt(&self, _: &PermissionRequest) -> PermissionDecision {
                let policies = self.policies.lock().unwrap().clone();

                for policy in policies {
                    assert!(
                        policy
                            .check(&desc(PermissionKind::Env, "ALLOWED"), || {
                                panic!("authorized operations must not collect prompt metadata")
                            })
                            .is_ok()
                    );
                    assert!(
                        policy
                            .check(&desc(PermissionKind::Env, "RECURSIVE"), || {
                                panic!("recursive operations must not collect prompt metadata")
                            })
                            .is_err()
                    );
                    assert_eq!(
                        policy.query(&desc(PermissionKind::Env, "RECURSIVE")).state,
                        PermissionState::Prompt,
                    );
                }

                PermissionDecision::Allow
            }
        }

        let policies = Arc::new(Mutex::new(Vec::new()));
        let build = || {
            PermissionsContainer::builder()
                .allow(desc(PermissionKind::Env, "ALLOWED"))
                .prompter(RecursivePrompt {
                    policies: policies.clone(),
                })
                .build()
        };
        let first = build();
        let second = build();
        *policies.lock().unwrap() = vec![first.clone(), first.inherit(), second.clone()];

        assert!(
            first
                .check(&desc(PermissionKind::Env, "FIRST"), || (None, vec![]))
                .is_ok()
        );
        assert!(
            second
                .check(&desc(PermissionKind::Env, "SECOND"), || (None, vec![]))
                .is_ok()
        );

        // The custom prompter deliberately owns policies for this test only.
        policies.lock().unwrap().clear();
    }

    #[test]
    fn prompt_recursion_state_is_restored_after_panics() {
        struct PanicOnce(AtomicUsize);

        impl PermissionPrompter for PanicOnce {
            fn prompt(&self, _: &PermissionRequest) -> PermissionDecision {
                if self.0.fetch_add(1, Ordering::SeqCst) == 0 {
                    panic!("custom prompter failed");
                }

                PermissionDecision::Allow
            }
        }

        let policy = PermissionsContainer::builder()
            .prompter(PanicOnce(AtomicUsize::new(0)))
            .build();
        let resource = desc(PermissionKind::Env, "KEY");
        let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            policy.request(&resource, || (None, vec![]));
        }));

        assert!(panic.is_err());
        assert_eq!(policy.query(&resource).state, PermissionState::Prompt);
        assert!(policy.request(&resource, || (None, vec![])).granted());
    }

    #[test]
    fn interruption_wakes_serialization_waiters_and_discards_late_approval() {
        use std::sync::mpsc;

        struct BlockingPrompt {
            calls: AtomicUsize,
            entered: mpsc::Sender<()>,
        }
        impl PermissionPrompter for BlockingPrompt {
            fn prompt(&self, request: &PermissionRequest) -> PermissionDecision {
                if self.calls.fetch_add(1, Ordering::SeqCst) == 0 {
                    let (send, receive) = mpsc::channel();
                    let _cancelled = request.cancellation.on_cancel(move || {
                        let _ = send.send(());
                    });
                    self.entered.send(()).unwrap();
                    receive.recv().unwrap();
                }
                PermissionDecision::Allow
            }
        }
        let (send, receive) = mpsc::channel();
        let policy = PermissionsContainer::builder()
            .prompter(BlockingPrompt {
                calls: AtomicUsize::new(0),
                entered: send,
            })
            .build();
        let first = PromptCancellation::default();
        let second = PromptCancellation::default();
        std::thread::scope(|scope| {
            let first_request = scope.spawn(|| {
                policy.request_with_metadata(&desc(PermissionKind::Env, "FIRST"), || {
                    PermissionOrigin {
                        cancellation: first.clone(),
                        ..Default::default()
                    }
                })
            });
            receive.recv().unwrap();
            let (entered, entering) = mpsc::channel();
            let policy = &policy;
            let cancellation = &second;
            let second_request = scope.spawn(move || {
                policy.request_with_metadata(&desc(PermissionKind::Env, "SECOND"), || {
                    entered.send(()).unwrap();
                    PermissionOrigin {
                        cancellation: cancellation.clone(),
                        ..Default::default()
                    }
                })
            });
            entering.recv().unwrap();
            second.cancel();
            assert_eq!(
                second_request.join().unwrap().state,
                PermissionState::Denied
            );
            first.cancel();
            assert_eq!(first_request.join().unwrap().state, PermissionState::Denied);
        });
        assert_eq!(
            policy.query(&desc(PermissionKind::Env, "FIRST")).state,
            PermissionState::Prompt
        );
        assert!(
            policy
                .request(&desc(PermissionKind::Env, "THIRD"), || (None, vec![]))
                .granted()
        );
    }

    #[test]
    fn revoking_during_prompt_discards_stale_grant() {
        struct BlockingPrompt {
            entered: Arc<std::sync::Barrier>,
            finish: Arc<std::sync::Barrier>,
        }
        impl PermissionPrompter for BlockingPrompt {
            fn prompt(&self, _: &PermissionRequest) -> PermissionDecision {
                self.entered.wait();
                self.finish.wait();
                PermissionDecision::Allow
            }
        }
        let entered = Arc::new(std::sync::Barrier::new(2));
        let finish = Arc::new(std::sync::Barrier::new(2));
        let policy = PermissionsContainer::builder()
            .prompter(BlockingPrompt {
                entered: entered.clone(),
                finish: finish.clone(),
            })
            .build();
        let env = desc(PermissionKind::Env, "KEY");
        std::thread::scope(|scope| {
            let request = scope.spawn(|| policy.request(&env, || (None, vec![])));
            entered.wait();
            policy.revoke(&env);
            finish.wait();
            assert!(!request.join().unwrap().granted());
        });
        assert_eq!(policy.query(&env).state, PermissionState::Prompt);
    }

    #[test]
    fn network_hosts_and_ports_are_scoped() {
        let permissions = PermissionsContainer::builder()
            .allow(desc(PermissionKind::Net, "EXAMPLE.COM:443"))
            .allow(desc(PermissionKind::Net, "[::1]:80"))
            .build();
        assert!(
            permissions
                .query(&desc(PermissionKind::Net, "example.com:443"))
                .granted()
        );
        assert!(
            !permissions
                .query(&desc(PermissionKind::Net, "example.com:80"))
                .granted()
        );
        assert!(
            !permissions
                .query(&desc(PermissionKind::Net, "example.com"))
                .granted()
        );
        assert!(
            permissions
                .query(&desc(PermissionKind::Net, "[0:0:0:0:0:0:0:1]:80"))
                .granted()
        );
    }

    #[test]
    fn worker_inheritance_cannot_escalate_or_revoke_the_parent() {
        let env = desc(PermissionKind::Env, "PUBLIC");
        let parent = PermissionsContainer::builder().allow(env.clone()).build();
        let child = parent.inherit();
        assert!(child.query(&env).granted());
        child.revoke(&env);
        assert!(!child.query(&env).granted());
        assert!(parent.query(&env).granted());
        let other = parent.inherit();
        parent.revoke(&env);
        assert!(!other.query(&env).granted());
    }

    #[test]
    fn restricted_children_cannot_add_ungranted_permissions() {
        let parent = PermissionsContainer::builder()
            .allow(desc(PermissionKind::Net, "localhost:3000"))
            .build();
        let allowed = desc(PermissionKind::Net, "localhost:3000");
        let denied = desc(PermissionKind::Net, "localhost:3001");
        assert!(
            PermissionsContainer::builder()
                .allow(denied)
                .build_child(&parent)
                .is_err()
        );
        let child = PermissionsContainer::builder()
            .allow(allowed.clone())
            .build_child(&parent)
            .unwrap();
        assert!(child.query(&allowed).granted());
        parent.drop_permission(&allowed);
        assert!(!child.query(&allowed).granted());
    }

    #[cfg(unix)]
    #[test]
    fn denied_path_matches_symlink_target() {
        let path = std::env::temp_dir().join(format!("tuki-permissions-{}", std::process::id()));
        std::fs::create_dir(&path).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(path.clone());
        std::fs::create_dir(path.join("secret")).unwrap();
        std::os::unix::fs::symlink(path.join("secret"), path.join("alias")).unwrap();
        let denied = PermissionDescriptor::new_at(PermissionKind::Read, "secret", &path).unwrap();
        let alias = PermissionDescriptor::new_at(PermissionKind::Read, "alias", &path).unwrap();
        let policy = PermissionsContainer::builder()
            .allow_all()
            .deny(denied)
            .build();
        assert!(!policy.query(&alias).granted());
    }

    #[cfg(unix)]
    #[test]
    fn entry_permissions_do_not_follow_final_symlinks() {
        use std::fs;
        use std::os::unix::fs::symlink;

        let root =
            std::env::temp_dir().join(format!("tuki-permission-entry-{}", std::process::id()));
        fs::create_dir_all(root.join("allowed")).unwrap();
        fs::create_dir_all(root.join("outside")).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        fs::write(root.join("allowed/file"), "allowed").unwrap();
        fs::write(root.join("outside/file"), "outside").unwrap();
        symlink("../allowed/file", root.join("outside/link")).unwrap();
        symlink("../outside/file", root.join("allowed/link")).unwrap();
        symlink("missing", root.join("allowed/dangling")).unwrap();
        symlink("loop", root.join("allowed/loop")).unwrap();
        symlink("outside", root.join("alias")).unwrap();
        symlink("allowed", root.join("allowed-alias")).unwrap();

        let desc = |path: &str, mode| {
            PermissionDescriptor::new_path(
                PermissionKind::Write,
                root.join(path).to_str().unwrap(),
                mode,
            )
        };
        let policy = PermissionsContainer::builder()
            .allow(desc("allowed", PathAccess::Follow).unwrap())
            .build();
        let granted = |path, mode| policy.query(&desc(path, mode).unwrap()).granted();
        assert!(granted("outside/link", PathAccess::Follow));
        assert!(!granted("outside/link", PathAccess::Entry));
        assert!(granted("allowed/link", PathAccess::Entry));
        assert!(!granted("allowed/link", PathAccess::Follow));
        assert!(granted("allowed/dangling", PathAccess::Entry));
        assert!(granted("allowed/loop", PathAccess::Entry));
        assert!(desc("allowed/dangling", PathAccess::Follow).is_err());
        assert!(desc("allowed/loop", PathAccess::Follow).is_err());
        assert!(!granted("alias/link", PathAccess::Entry));
        assert!(granted("allowed-alias/link", PathAccess::Entry));
        assert!(granted("allowed-alias/new", PathAccess::Entry));

        // Deny a symlink even when reached through a different parent alias.
        let denied = PermissionsContainer::builder()
            .allow_all()
            .deny(desc("allowed/link", PathAccess::Follow).unwrap())
            .deny(
                PermissionDescriptor::new_denial_at(
                    PermissionKind::Write,
                    "allowed/dangling",
                    &root,
                )
                .unwrap(),
            )
            .deny(
                PermissionDescriptor::new_denial_at(PermissionKind::Write, "allowed/loop", &root)
                    .unwrap(),
            )
            .build();
        for path in [
            "allowed-alias/link",
            "allowed-alias/dangling",
            "allowed-alias/loop",
        ] {
            assert!(
                !denied
                    .query(&desc(path, PathAccess::Entry).unwrap())
                    .granted(),
                "{path}"
            );
        }
        assert!(
            !denied
                .query(&desc("allowed-alias/link", PathAccess::Follow).unwrap())
                .granted()
        );
        assert!(
            denied
                .query(&desc("allowed/file", PathAccess::Entry).unwrap())
                .granted()
        );
    }

    #[cfg(any(windows, target_os = "macos"))]
    #[test]
    fn entry_denials_match_case_aliases_of_new_files() {
        let root =
            std::env::temp_dir().join(format!("tuki-permission-entry-case-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let denied = PermissionDescriptor::new_at(PermissionKind::Write, "Secret", &root).unwrap();
        let policy = PermissionsContainer::builder()
            .allow_all()
            .deny(denied)
            .build();
        std::fs::write(root.join("secret"), "secret").unwrap();
        let entry = PermissionDescriptor::new_path(
            PermissionKind::Write,
            root.join("SECRET").to_str().unwrap(),
            PathAccess::Entry,
        )
        .unwrap();
        assert!(!policy.query(&entry).granted());
        std::fs::remove_dir_all(root).unwrap();
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn entry_denials_match_existing_unicode_aliases() {
        use std::{fs, os::unix::fs::symlink};
        let root = std::env::temp_dir().join(format!(
            "tuki-permission-entry-unicode-{}",
            std::process::id()
        ));
        fs::create_dir_all(&root).unwrap();
        let original = root.join("caf\u{e9}");
        let alias = root.join("cafe\u{301}");
        symlink("missing", &original).unwrap();
        let policy = PermissionsContainer::builder()
            .allow_all()
            .deny(
                PermissionDescriptor::new_denial(PermissionKind::Write, original.to_str().unwrap())
                    .unwrap(),
            )
            .build();
        if alias.symlink_metadata().is_ok() {
            let request = PermissionDescriptor::new_path(
                PermissionKind::Write,
                alias.to_str().unwrap(),
                PathAccess::Entry,
            )
            .unwrap();
            assert!(!policy.query(&request).granted());
        }
        fs::remove_dir_all(root).unwrap();
    }

    // Linux permits removing the current directory, so getcwd can fail while
    // absolute paths and unrelated OS resources remain usable.
    #[cfg(target_os = "linux")]
    #[test]
    fn descriptors_without_relative_paths_do_not_need_cwd() {
        const CHILD: &str = "TUKI_TEST_DELETED_CWD";
        if std::env::var_os(CHILD).is_some() {
            let directory = std::env::current_dir().unwrap();
            let absolute = directory.parent().unwrap().join("absolute");
            let absolute = absolute.to_str().unwrap();
            let resources = [
                (PermissionKind::Env, "PUBLIC"),
                (PermissionKind::Net, "localhost:80"),
                (PermissionKind::Sys, "hostname"),
                (PermissionKind::Read, absolute),
            ];
            let mut builder = PermissionsContainer::builder();
            for (kind, resource) in resources {
                builder = builder.allow(desc(kind, resource));
            }
            let policy = builder.build();
            std::fs::remove_dir(directory).unwrap();
            assert!(std::env::current_dir().is_err());

            for (kind, resource) in resources {
                assert!(policy.query(&desc(kind, resource)).granted());
            }
            assert!(PermissionDescriptor::new(PermissionKind::Read, "relative").is_err());
            return;
        }

        let directory =
            std::env::temp_dir().join(format!("tuki-permissions-cwd-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "tests::descriptors_without_relative_paths_do_not_need_cwd",
            ])
            .env(CHILD, "1")
            .current_dir(&directory)
            .output()
            .unwrap();
        let _ = std::fs::remove_dir(&directory);
        assert!(output.status.success(), "{output:?}");
    }

    #[test]
    fn paths_use_components_and_resolve_dot_dot() {
        let cwd = std::env::current_dir().unwrap();
        let allowed = PermissionDescriptor::new_at(PermissionKind::Read, "data", &cwd).unwrap();
        let permissions = PermissionsContainer::builder().allow(allowed).build();
        assert!(
            permissions
                .query(&desc(PermissionKind::Read, "data/a"))
                .granted()
        );
        assert!(
            !permissions
                .query(&desc(PermissionKind::Read, "database"))
                .granted()
        );
        let outside = PermissionDescriptor::new(PermissionKind::Read, "data/../file");
        assert!(outside.is_err() || !permissions.query(&outside.unwrap()).granted());
    }
}

#[cfg(test)]
mod directional_network_tests {
    use super::*;

    fn net(kind: PermissionKind, resource: &str) -> PermissionDescriptor {
        PermissionDescriptor::new(kind, resource).unwrap()
    }

    #[test]
    fn umbrella_expands_and_revocation_preserves_the_other_direction() {
        use PermissionKind::*;
        let both = net(Net, ":443");
        let connect = net(NetConnect, "example.com:443");
        let listen = net(NetListen, "example.com:443");
        let policy = PermissionsContainer::builder().allow(both.clone()).build();
        assert!(policy.query(&connect).granted());
        assert!(policy.query(&listen).granted());
        assert!(policy.query(&both).granted());
        policy.revoke(&connect);
        assert!(!policy.query(&connect).granted());
        assert!(policy.query(&listen).granted());
        assert!(!policy.query(&both).granted());
        policy.drop_permission(&both);
        assert!(!policy.query(&listen).granted());
    }

    #[test]
    fn directional_denials_override_aggregate_grants_and_inheritance() {
        use PermissionKind::*;
        let listen = net(NetListen, ":3000");
        let connect = net(NetConnect, "localhost:3000");
        let both = net(Net, "localhost:3000");
        let parent = PermissionsContainer::builder()
            .allow_all()
            .deny(listen)
            .build();
        assert!(parent.query(&connect).granted());
        assert!(!parent.query(&both).granted());
        let child = parent.inherit();
        assert!(child.query(&connect).granted());
        assert!(!child.query(&both).granted());
        assert!(
            PermissionsContainer::builder()
                .allow(both.clone())
                .build_child(&parent)
                .is_err()
        );
        parent.drop_permission(&connect);
        assert!(!child.query(&connect).granted());
    }

    #[test]
    fn independently_scoped_ports_and_wildcards() {
        use PermissionKind::*;
        let policy = PermissionsContainer::builder()
            .allow(net(NetListen, ":3000"))
            .allow(net(NetConnect, "localhost"))
            .deny(net(NetListen, "127.0.0.1:3000"))
            .build();
        assert!(policy.query(&net(NetListen, "localhost:3000")).granted());
        assert!(!policy.query(&net(NetListen, "127.0.0.1:3000")).granted());
        assert!(!policy.query(&net(NetListen, "0.0.0.0:3000")).granted());
        assert!(!policy.query(&net(NetListen, "[::]:3000")).granted());
        assert!(!policy.query(&net(NetListen, ":3000")).granted());
        assert!(policy.query(&net(NetConnect, "LOCALHOST.:3000")).granted());
        assert!(!policy.query(&net(NetConnect, "127.0.0.1:3000")).granted());
        assert!(!policy.query(&net(NetListen, "localhost:3001")).granted());
        assert!(policy.explicitly_denies(&net(NetListen, "[::ffff:127.0.0.1]:3000")));
    }

    #[test]
    fn ephemeral_listen_denies_and_exact_wildcard_rules() {
        use PermissionKind::*;
        let policy = PermissionsContainer::builder()
            .allow_all()
            .deny(net(NetListen, "127.0.0.1:3000"))
            .deny(net(NetListen, "0.0.0.0:4000"))
            .build();
        assert!(!policy.query(&net(NetListen, "127.0.0.1:0")).granted());
        assert!(!policy.query(&net(NetListen, "0.0.0.0:0")).granted());
        assert!(policy.query(&net(NetListen, "127.0.0.1:4000")).granted());
        assert!(policy.query(&net(NetListen, "[::1]:0")).granted());
        let policy = PermissionsContainer::builder()
            .allow(net(NetListen, "localhost:3000"))
            .build();
        assert!(!policy.query(&net(NetListen, "0.0.0.0:3000")).granted());
        assert!(!policy.query(&net(NetListen, "[::]:3000")).granted());
    }

    #[test]
    fn resource_validation_and_port_only_roundtrip() {
        use PermissionKind::*;
        for kind in [Net, NetConnect, NetListen] {
            assert_eq!(net(kind, ":3000").resource().as_deref(), Some(":3000"));
            assert_eq!(
                net(kind, "[0:0:0:0:0:0:0:1]:0").resource().as_deref(),
                Some("[::1]:0")
            );
            for invalid in [
                "",
                ":",
                ":65536",
                "localhost:",
                "http://localhost:80",
                "[::1]:x",
                "*:80",
            ] {
                assert!(
                    PermissionDescriptor::new(kind, invalid).is_err(),
                    "{invalid}"
                );
            }
        }
    }

    #[test]
    fn aggregate_request_prompts_for_each_direction_and_captures_origin_once() {
        struct NetworkPrompt;
        impl PermissionPrompter for NetworkPrompt {
            fn prompt(&self, request: &PermissionRequest) -> PermissionDecision {
                assert_eq!(request.api_name.as_deref(), Some("test"));
                match request.descriptor.kind() {
                    PermissionKind::NetConnect => PermissionDecision::Allow,
                    PermissionKind::NetListen => PermissionDecision::Deny,
                    _ => panic!("unexpected category"),
                }
            }
        }
        let policy = PermissionsContainer::builder()
            .prompter(NetworkPrompt)
            .build();
        let both = net(PermissionKind::Net, ":443");
        assert!(
            !policy
                .request(&both, || (Some("test".into()), vec![]))
                .granted()
        );
        assert!(
            policy
                .query(&net(PermissionKind::NetConnect, "localhost:443"))
                .granted()
        );
        assert!(
            !policy
                .query(&net(PermissionKind::NetListen, "localhost:443"))
                .granted()
        );
    }
}
