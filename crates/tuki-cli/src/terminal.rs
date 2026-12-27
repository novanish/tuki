//! A prompt temporarily owns terminal modes as well as input routing.
use std::io;
use tuki_runtime::permissions::PromptCancellation;

#[cfg(unix)]
pub fn read(cancellation: &PromptCancellation) -> io::Result<Vec<u8>> {
    use std::{
        io::Write,
        os::{fd::AsRawFd, unix::net::UnixStream},
        sync::Arc,
    };
    let (signal, receiver) = UnixStream::pair()?;
    signal.set_nonblocking(true)?;
    let signal = Arc::new(signal);
    let _cancelled = cancellation.on_cancel(move || {
        let _ = (&*signal).write(&[1]);
    });
    let mut descriptors = [
        libc::pollfd {
            fd: receiver.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        },
        libc::pollfd {
            fd: 0,
            events: libc::POLLIN,
            revents: 0,
        },
    ];
    loop {
        // SAFETY: both borrowed descriptors and the poll storage outlive this call.
        if unsafe { libc::poll(descriptors.as_mut_ptr(), 2, -1) } < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error);
        }
        if descriptors[0].revents != 0 || cancellation.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let mut byte = [0];
        // SAFETY: the input broker owns stdin and byte is writable for one byte.
        let count = unsafe { libc::read(0, byte.as_mut_ptr().cast(), 1) };
        if count >= 0 {
            return Ok(byte[..count as usize].to_vec());
        }
        let error = io::Error::last_os_error();
        if error.kind() != io::ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

#[cfg(windows)]
pub fn read(cancellation: &PromptCancellation) -> io::Result<Vec<u8>> {
    use std::{
        os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
        sync::Arc,
    };
    use windows_sys::Win32::{
        Foundation::{INVALID_HANDLE_VALUE, WAIT_OBJECT_0},
        System::{
            Console::{GetStdHandle, INPUT_RECORD, KEY_EVENT, ReadConsoleInputW, STD_INPUT_HANDLE},
            Threading::{CreateEventW, INFINITE, SetEvent, WaitForMultipleObjects},
        },
    };
    // SAFETY: default security, manual reset and no name create an owned event.
    let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if event.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: CreateEventW transferred ownership of this valid handle.
    let event = Arc::new(unsafe { OwnedHandle::from_raw_handle(event.cast()) });
    let signal = event.clone();
    let _cancelled = cancellation.on_cancel(move || {
        // SAFETY: the registration retains ownership of this event.
        unsafe {
            SetEvent(signal.as_raw_handle().cast());
        }
    });
    // SAFETY: the host owns this console handle for the duration of the prompt.
    let input = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if input.is_null() || input == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    let handles = [event.as_raw_handle().cast(), input];
    loop {
        // SAFETY: the two handles remain valid during this wait.
        let ready = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
        if ready == WAIT_OBJECT_0 {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if ready != WAIT_OBJECT_0 + 1 {
            return Err(io::Error::last_os_error());
        }
        let mut record: INPUT_RECORD = unsafe { std::mem::zeroed() };
        let mut count = 0;
        // Console waits also wake for resize and mouse events. Consume one event
        // instead of starting a ReadFile that could block again without a key.
        // SAFETY: record and count are valid writable output storage.
        if unsafe { ReadConsoleInputW(input, &mut record, 1, &mut count) } == 0 {
            return Err(io::Error::last_os_error());
        }
        if count == 1 && record.EventType == KEY_EVENT as u16 {
            // SAFETY: EventType identifies the active union field.
            let key = unsafe { record.Event.KeyEvent };
            let character = unsafe { key.uChar.UnicodeChar };
            if key.bKeyDown != 0 && character != 0 {
                return Ok(if character <= 0x7f {
                    vec![character as u8]
                } else {
                    vec![0]
                });
            }
        }
    }
}

#[cfg(unix)]
pub struct Mode(Option<libc::termios>);

#[cfg(unix)]
impl Mode {
    pub fn acquire() -> io::Result<Self> {
        let mut previous = unsafe { std::mem::zeroed() };
        // SAFETY: stdin is borrowed and the termios storage is valid.
        if unsafe { libc::tcgetattr(0, &mut previous) } < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut raw = previous;
        // Read decision bytes directly, including Ctrl+C and Ctrl+D. Keep output
        // processing so the prompt does not change stdout/stderr line endings.
        unsafe { libc::cfmakeraw(&mut raw) };
        raw.c_oflag = previous.c_oflag;
        if unsafe { libc::tcsetattr(0, libc::TCSANOW, &raw) } < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(Some(previous)))
    }

    pub fn restore(&mut self) -> io::Result<()> {
        if let Some(previous) = &self.0 {
            // SAFETY: restore the saved flags on the borrowed stdin descriptor.
            if unsafe { libc::tcsetattr(0, libc::TCSANOW, previous) } < 0 {
                return Err(io::Error::last_os_error());
            }
            self.0 = None;
        }
        Ok(())
    }
}

#[cfg(unix)]
impl Drop for Mode {
    fn drop(&mut self) {
        // Best effort during unwinding; the normal prompt path checks restoration.
        let _ = self.restore();
    }
}

#[cfg(windows)]
pub struct Mode {
    handle: windows_sys::Win32::Foundation::HANDLE,
    previous: Option<u32>,
}

#[cfg(windows)]
impl Mode {
    pub fn acquire() -> io::Result<Self> {
        use windows_sys::Win32::System::Console::{
            ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, GetConsoleMode,
            GetStdHandle, STD_INPUT_HANDLE, SetConsoleMode,
        };
        // SAFETY: the standard input handle is borrowed from the host.
        let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        let mut previous = 0;
        if unsafe { GetConsoleMode(handle, &mut previous) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let mode = previous & !(ENABLE_ECHO_INPUT | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
        if unsafe { SetConsoleMode(handle, mode) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            handle,
            previous: Some(previous),
        })
    }

    pub fn restore(&mut self) -> io::Result<()> {
        if let Some(previous) = self.previous {
            // SAFETY: the host owns the handle and the saved console flags.
            if unsafe { windows_sys::Win32::System::Console::SetConsoleMode(self.handle, previous) }
                == 0
            {
                return Err(io::Error::last_os_error());
            }
            self.previous = None;
        }
        Ok(())
    }
}

#[cfg(windows)]
impl Drop for Mode {
    fn drop(&mut self) {
        let _ = self.restore();
    }
}
