//! Authorize paths before scheduling work and revalidate under a process-wide
//! gate immediately before touching the filesystem. The gate covers restricted
//! runtimes' own path mutations; external processes are not under Tuki's control.
use std::path::Path;

use tuki_core::{
    permissions::{self, PathAccess, PermissionDescriptor, PermissionKind, PermissionsContainer},
    values::{Ctx, Result},
};

use crate::path_ops::{FsError, FsResult};

pub(crate) struct Access {
    policy: PermissionsContainer,
    paths: Vec<(PermissionKind, String, PathAccess)>,
}

impl Access {
    pub(crate) fn new(ctx: Ctx<'_>) -> Result<Self> {
        Ok(Self {
            policy: permissions::current(ctx)?,
            paths: Vec::new(),
        })
    }

    // Snapshot cwd on the runtime thread, rather than allowing an asynchronous
    // operation to resolve a different path after process.chdir().
    pub(crate) fn path(&self, path: String) -> Result<String> {
        if !self.policy.is_enabled() || path.is_empty() {
            return Ok(path);
        }
        // On Unix, absolute() drops a terminal "/." which can change whether
        // the actual syscall follows a symlink.
        #[cfg(unix)]
        let path = if Path::new(&path).is_absolute() {
            std::path::PathBuf::from(path)
        } else {
            std::env::current_dir()?.join(path)
        };
        #[cfg(not(unix))]
        let path = std::path::absolute(path)?;
        path.into_os_string().into_string().map_err(|_| {
            tuki_core::values::Error::message("Cannot authorize a non-Unicode path")
                .with_code("ERR_ACCESS_DENIED")
        })
    }

    pub(crate) fn check(
        &mut self,
        ctx: Ctx<'_>,
        kind: PermissionKind,
        path: &str,
        api: &str,
    ) -> Result<()> {
        self.check_path(ctx, kind, path, PathAccess::Follow, api)
    }

    pub(crate) fn check_path(
        &mut self,
        ctx: Ctx<'_>,
        kind: PermissionKind,
        path: &str,
        mode: PathAccess,
        api: &str,
    ) -> Result<()> {
        permissions::check_path(ctx, kind, path, mode, api)?;
        if self.policy.is_enabled() {
            self.paths.push((kind, path.to_owned(), mode));
            if mode == PathAccess::Entry && permissions::entry_may_follow(path) {
                permissions::check_path(ctx, kind, path, PathAccess::Follow, api)?;
                self.paths.push((kind, path.to_owned(), PathAccess::Follow));
            }
        }
        Ok(())
    }

    pub(crate) fn check_current(
        &self,
        kind: PermissionKind,
        path: &Path,
        mode: PathAccess,
    ) -> FsResult<()> {
        if self.policy.allows_all(kind) {
            return Ok(());
        }
        let text = path
            .to_str()
            .ok_or_else(|| FsError::denied("Invalid path".into(), path))?;
        let descriptor = PermissionDescriptor::new_path(kind, text, mode)
            .map_err(|e| FsError::denied(e.to_string(), path))?;
        if self.policy.query(&descriptor).granted() {
            Ok(())
        } else {
            Err(FsError::denied(format!("Requires {descriptor}"), path))
        }
    }

    pub(crate) fn open<T>(
        &self,
        path: &Path,
        operation: impl FnOnce() -> FsResult<T>,
    ) -> FsResult<T> {
        if !self.policy.is_enabled() {
            return operation();
        }
        let gate = permissions::PATH_GATE
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for (kind, name, mode) in &self.paths {
            self.check_current(*kind, Path::new(name), *mode)?;
        }
        // The special-file check must use the same final-link semantics as the
        // authorized open. An exclusive or no-follow open must not inspect the
        // target of a symlink that the caller was only allowed to access as an entry.
        let follows = self
            .paths
            .iter()
            .any(|(_, name, mode)| Path::new(name) == path && *mode == PathAccess::Follow);
        let metadata = if follows {
            std::fs::metadata(path)
        } else {
            std::fs::symlink_metadata(path)
        };
        if metadata.is_ok_and(|metadata| {
            !metadata.is_file() && !metadata.is_dir() && !metadata.is_symlink()
        }) {
            // Special files can block while opening or expose capabilities
            // unrelated to the pathname. Require full grants and do not
            // serialize their potentially blocking open against other opens.
            if self
                .paths
                .iter()
                .any(|(kind, _, _)| !self.policy.allows_all(*kind))
            {
                return Err(FsError::denied(
                    "Special files require category-wide access".into(),
                    path,
                ));
            }
            drop(gate);
            return operation();
        }
        operation()
    }

    pub(crate) fn run<T>(&self, operation: impl FnOnce() -> FsResult<T>) -> FsResult<T> {
        if !self.policy.is_enabled() {
            return operation();
        }
        let _gate = permissions::PATH_GATE
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for (kind, path, mode) in &self.paths {
            self.check_current(*kind, Path::new(path), *mode)?;
        }
        operation()
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use std::{fs, os::unix::fs::symlink, path::PathBuf};

    #[test]
    fn queued_checks_preserve_entry_mode_and_resolve_intermediate_links_again() {
        let root =
            std::env::temp_dir().join(format!("tuki-fs-entry-recheck-{}", std::process::id()));
        fs::create_dir_all(root.join("allowed")).unwrap();
        fs::create_dir_all(root.join("outside")).unwrap();
        struct Cleanup(PathBuf);
        impl Drop for Cleanup {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let _cleanup = Cleanup(root.clone());
        fs::write(root.join("allowed/target"), "allowed").unwrap();
        fs::write(root.join("outside/target"), "outside").unwrap();
        symlink("../outside/target", root.join("allowed/link")).unwrap();
        symlink("../allowed/target", root.join("outside/link")).unwrap();
        symlink("allowed", root.join("alias")).unwrap();

        let kind = PermissionKind::Write;
        let policy = PermissionsContainer::builder()
            .allow(PermissionDescriptor::new(kind, root.join("allowed").to_str().unwrap()).unwrap())
            .build();
        let path = root.join("alias/link").to_str().unwrap().to_owned();
        let entry = PermissionDescriptor::new_path(kind, &path, PathAccess::Entry).unwrap();
        assert!(policy.query(&entry).granted());

        let access = Access {
            policy,
            paths: vec![(kind, path.clone(), PathAccess::Entry)],
        };
        // Rechecking as Follow here would incorrectly deny the queued work.
        assert!(access.run(|| Ok(())).is_ok());

        // Host mutation between scheduling and execution. The new link's
        // target is allowed, but its entry is outside the grant.
        fs::remove_file(root.join("alias")).unwrap();
        symlink("outside", root.join("alias")).unwrap();
        assert!(
            access
                .policy
                .query(&PermissionDescriptor::new(kind, &path).unwrap())
                .granted()
        );
        assert!(
            access
                .run::<()>(|| panic!("Unauthorized queued syscall ran"))
                .is_err()
        );
        assert!(
            fs::symlink_metadata(root.join("outside/link"))
                .unwrap()
                .is_symlink()
        );
    }
}
