//! Ownership of host stdin shared by native readers and trusted terminal prompts.
//!
//! An outstanding OS read cannot always be cancelled atomically. During a prompt,
//! that reader hands its result to the prompt and waits before reading again.
use std::{
    collections::VecDeque,
    io,
    sync::{
        Arc, Condvar, Mutex, MutexGuard,
        atomic::{AtomicBool, Ordering},
    },
};

#[derive(Default)]
struct State {
    reading: bool,
    prompting: bool,
    input: VecDeque<io::Result<Vec<u8>>>,
}

static STATE: Mutex<State> = Mutex::new(State {
    reading: false,
    prompting: false,
    input: VecDeque::new(),
});
static CHANGED: Condvar = Condvar::new();

#[derive(Clone, Default)]
pub struct ReadCancellation(Arc<AtomicBool>);

pub struct CancelReadOnDrop(ReadCancellation);

impl ReadCancellation {
    pub fn pair() -> (CancelReadOnDrop, Self) {
        let token = Self::default();
        (CancelReadOnDrop(token.clone()), token)
    }
}

impl Drop for CancelReadOnDrop {
    fn drop(&mut self) {
        let _state = lock();
        self.0.0.store(true, Ordering::Release);
        CHANGED.notify_all();
    }
}

fn lock() -> MutexGuard<'static, State> {
    STATE.lock().unwrap_or_else(|error| error.into_inner())
}

fn wait(state: MutexGuard<'static, State>) -> MutexGuard<'static, State> {
    CHANGED
        .wait(state)
        .unwrap_or_else(|error| error.into_inner())
}

struct Reading(bool);

impl Reading {
    fn finish(mut self) -> MutexGuard<'static, State> {
        let mut state = lock();
        state.reading = false;
        self.0 = false;
        CHANGED.notify_all();
        state
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        if self.0 {
            lock().reading = false;
            CHANGED.notify_all();
        }
    }
}

/// Read stdin on a native blocking worker. The callback may be called again if
/// its result was consumed by a prompt. It must hold no VM state or stdio lock.
pub fn read(operation: impl FnMut() -> io::Result<Vec<u8>>) -> io::Result<Vec<u8>> {
    read_cancellable(&ReadCancellation::default(), operation)
}

pub fn read_cancellable(
    cancellation: &ReadCancellation,
    mut operation: impl FnMut() -> io::Result<Vec<u8>>,
) -> io::Result<Vec<u8>> {
    loop {
        let mut state = lock();
        while state.reading || state.prompting {
            if cancellation.0.load(Ordering::Acquire) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            state = wait(state);
        }
        if cancellation.0.load(Ordering::Acquire) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        state.reading = true;
        drop(state);
        let reading = Reading(true);

        let result = operation();

        let mut state = reading.finish();
        if state.prompting {
            state.input.push_back(result);
            CHANGED.notify_all();
            continue;
        }
        CHANGED.notify_all();
        return result;
    }
}

/// Exclusive stdin ownership. Native readers stay suspended until this is dropped.
pub struct PromptInput;

impl PromptInput {
    pub fn acquire() -> Self {
        Self::acquire_cancellable(&crate::permissions::PromptCancellation::default())
            .expect("an uncancellable input lease cannot be interrupted")
    }

    pub fn acquire_cancellable(
        cancellation: &crate::permissions::PromptCancellation,
    ) -> io::Result<Self> {
        let _cancelled = cancellation.on_cancel(|| {
            let _state = lock();
            CHANGED.notify_all();
        });
        let mut state = lock();
        while state.prompting && !cancellation.is_cancelled() {
            state = wait(state);
        }
        if cancellation.is_cancelled() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        state.prompting = true;
        Ok(Self)
    }

    /// Consume the outstanding native read, or read directly when none exists.
    pub fn read(&self, operation: impl FnOnce() -> io::Result<Vec<u8>>) -> io::Result<Vec<u8>> {
        self.read_cancellable(
            &crate::permissions::PromptCancellation::default(),
            operation,
        )
    }

    pub fn read_cancellable(
        &self,
        cancellation: &crate::permissions::PromptCancellation,
        operation: impl FnOnce() -> io::Result<Vec<u8>>,
    ) -> io::Result<Vec<u8>> {
        let _cancelled = cancellation.on_cancel(|| {
            let _state = lock();
            CHANGED.notify_all();
        });
        let mut state = lock();
        loop {
            if cancellation.is_cancelled() {
                return Err(io::ErrorKind::Interrupted.into());
            }
            if let Some(input) = state.input.pop_front() {
                return input;
            }
            if !state.reading {
                state.reading = true;
                break;
            }
            state = wait(state);
        }
        drop(state);
        let reading = Reading(true);

        let result = operation();

        drop(reading.finish());
        result
    }
}

impl Drop for PromptInput {
    fn drop(&mut self) {
        let mut state = lock();
        state.prompting = false;
        state.input.clear();
        CHANGED.notify_all();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc;

    static TEST_GATE: Mutex<()> = Mutex::new(());

    #[test]
    fn outstanding_reads_transfer_to_prompt_and_resume_after_release() {
        let _serial = TEST_GATE.lock().unwrap();
        let (started, start) = mpsc::channel();
        let (send, receive) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            read(|| {
                started.send(()).unwrap();
                Ok(receive.recv().unwrap())
            })
        });
        start.recv().unwrap();
        let prompt = PromptInput::acquire();

        send.send(b"y\r".to_vec()).unwrap();
        let decision = prompt
            .read(|| panic!("an OS read is already outstanding"))
            .unwrap();

        assert_eq!(decision, b"y\r");
        assert!(start.try_recv().is_err());
        drop(prompt);
        start.recv().unwrap();
        send.send(b"application input".to_vec()).unwrap();
        assert_eq!(worker.join().unwrap().unwrap(), b"application input");
    }

    #[test]
    fn panicking_readers_release_input_ownership() {
        let _serial = TEST_GATE.lock().unwrap();
        assert!(std::panic::catch_unwind(|| read(|| panic!("reader failed"))).is_err());
        let prompt = PromptInput::acquire();
        assert!(std::panic::catch_unwind(|| prompt.read(|| panic!("prompt read failed"))).is_err());
        assert_eq!(prompt.read(|| Ok(b"n".to_vec())).unwrap(), b"n");
        drop(prompt);
        assert_eq!(read(|| Ok(b"next".to_vec())).unwrap(), b"next");
    }

    #[test]
    fn cancelled_readers_leave_the_prompt_without_waiting_for_input() {
        let _serial = TEST_GATE.lock().unwrap();
        let prompt = PromptInput::acquire();
        let (guard, cancellation) = ReadCancellation::pair();
        let (started, start) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            started.send(()).unwrap();
            read_cancellable(&cancellation, || panic!("cancelled reader acquired stdin"))
        });
        start.recv().unwrap();

        drop(guard);
        let result = worker.join().unwrap();

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::Interrupted);
        assert_eq!(prompt.read(|| Ok(b"y".to_vec())).unwrap(), b"y");
    }
}
