//! Optional descriptor provider installed by the filesystem extension.
use std::{fs::File, io};
use tuki_core::{
    state,
    values::{Ctx, Result},
};

/// A duplicated descriptor and the rights granted when it was opened.
pub struct Descriptor {
    pub file: File,
    pub read: bool,
    pub write: bool,
}

pub struct DescriptorProvider(pub for<'a> fn(Ctx<'a>, u32) -> Result<File>);
pub struct DescriptorProviderWithRights(pub for<'a> fn(Ctx<'a>, u32) -> Result<Descriptor>);

pub fn duplicate(ctx: Ctx<'_>, fd: u32) -> Result<File> {
    Ok(duplicate_with_rights(ctx, fd)?.file)
}

pub fn duplicate_with_rights(ctx: Ctx<'_>, fd: u32) -> Result<Descriptor> {
    if fd <= 2 {
        let file =
            standard(fd).map_err(|e| crate::uv::throw_context(ctx, &e, "spawn", None, None))?;
        return Ok(Descriptor {
            file,
            read: fd == 0,
            write: fd != 0,
        });
    }
    let provider = state::with_state(ctx, |state| {
        Ok(state
            .get::<DescriptorProviderWithRights>()
            .ok()
            .map(|p| p.0))
    })?;
    if let Some(provider) = provider {
        return provider(ctx, fd);
    }
    let provider = state::with_state(ctx, |state| {
        Ok(state.get::<DescriptorProvider>().ok().map(|p| p.0))
    })?;
    if let Some(provider) = provider {
        return Ok(Descriptor {
            file: provider(ctx, fd)?,
            read: false,
            write: false,
        });
    }
    #[cfg(unix)]
    let error = io::Error::from_raw_os_error(libc::EBADF);
    #[cfg(not(unix))]
    let error = io::Error::from_raw_os_error(6);
    Err(crate::uv::throw_context(ctx, &error, "spawn", None, None))
}
pub(crate) fn standard(fd: u32) -> io::Result<File> {
    #[cfg(unix)]
    {
        use std::os::fd::AsFd;
        Ok(File::from(match fd {
            0 => io::stdin().as_fd().try_clone_to_owned()?,
            1 => io::stdout().as_fd().try_clone_to_owned()?,
            2 => io::stderr().as_fd().try_clone_to_owned()?,
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        }))
    }
    #[cfg(windows)]
    {
        use std::os::windows::io::AsHandle;
        Ok(File::from(match fd {
            0 => io::stdin().as_handle().try_clone_to_owned()?,
            1 => io::stdout().as_handle().try_clone_to_owned()?,
            2 => io::stderr().as_handle().try_clone_to_owned()?,
            _ => return Err(io::ErrorKind::InvalidInput.into()),
        }))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = fd;
        Err(io::ErrorKind::Unsupported.into())
    }
}
