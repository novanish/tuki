//! Host interruption wakes blocking permission prompts without polling.
use std::sync::{Arc, Mutex, Weak};

type Callback = dyn Fn() + Send + Sync;

#[derive(Default)]
struct State {
    cancelled: bool,
    callbacks: Vec<Weak<Callback>>,
}

#[derive(Clone, Default)]
pub struct PromptCancellation(Arc<Mutex<State>>);

impl std::fmt::Debug for PromptCancellation {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PromptCancellation")
            .field("cancelled", &self.is_cancelled())
            .finish()
    }
}

pub struct CancellationRegistration {
    _callback: Arc<Callback>,
}

/// Cancels an individual asynchronous request when its owning future is dropped.
pub struct PromptScope {
    cancellation: PromptCancellation,
    _parent: CancellationRegistration,
}

impl PromptScope {
    pub fn cancellation(&self) -> PromptCancellation {
        self.cancellation.clone()
    }
}

impl Drop for PromptScope {
    fn drop(&mut self) {
        self.cancellation.cancel();
    }
}

impl PromptCancellation {
    pub fn scope(&self) -> PromptScope {
        let cancellation = Self::default();
        let signal = cancellation.clone();
        let parent = self.on_cancel(move || signal.cancel());
        PromptScope {
            cancellation,
            _parent: parent,
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.0
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .cancelled
    }

    pub fn cancel(&self) {
        let callbacks = {
            let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
            if state.cancelled {
                return;
            }
            state.cancelled = true;
            std::mem::take(&mut state.callbacks)
        };
        // Callbacks may acquire input or prompt gates. Never invoke them under
        // the cancellation lock or the VM's interrupt lifetime lock.
        for callback in callbacks
            .into_iter()
            .filter_map(|callback| callback.upgrade())
        {
            callback();
        }
    }

    pub fn on_cancel(
        &self,
        callback: impl Fn() + Send + Sync + 'static,
    ) -> CancellationRegistration {
        let callback: Arc<Callback> = Arc::new(callback);
        let cancelled = {
            let mut state = self.0.lock().unwrap_or_else(|error| error.into_inner());
            state
                .callbacks
                .retain(|callback| callback.strong_count() > 0);
            state.callbacks.push(Arc::downgrade(&callback));
            state.cancelled
        };
        if cancelled {
            callback();
        }
        CancellationRegistration {
            _callback: callback,
        }
    }
}
