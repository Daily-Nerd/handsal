//! SG-10: the signer limits prompt frequency per process and never runs while another of its prompts is open.
//!
//! Owner of both rules. "Another prompt is open" may span processes, so it is a lock behind a port that the
//! platform supplies; the guard also refuses to re-enter itself. The limit is a count of prompts in a window, and a
//! refused call is not counted. A signer keeps one guard for the life of its process.

use crate::value::{Checked, Refusal};
use std::any::Any;
use std::sync::{Mutex, MutexGuard, PoisonError};

/// The lock every signer of one key shares.
pub trait PromptLock: Send + Sync {
    /// Takes the lock, held until the value is dropped. `prompt_refused` when a prompt is open elsewhere,
    /// `internal` when the lock cannot be taken at all.
    fn acquire(&self) -> Checked<Box<dyn Any>>;
}

struct State {
    open: bool,
    recent: Vec<i64>,
}

pub struct PromptGuard {
    lock: Box<dyn PromptLock>,
    max_prompts: usize,
    per_seconds: i64,
    state: Mutex<State>,
}

/// Marks the guard open for the life of one prompt, however the prompt ends.
struct Open<'a>(&'a PromptGuard);

impl Drop for Open<'_> {
    fn drop(&mut self) {
        self.0.state().open = false;
    }
}

/// The limit of a signer: this many prompts in a window of this many seconds.
pub const MAX_PROMPTS: usize = 5;
pub const WINDOW_SECONDS: i64 = 60;

impl PromptGuard {
    /// At most `MAX_PROMPTS` in `WINDOW_SECONDS`.
    pub fn new(lock: Box<dyn PromptLock>) -> PromptGuard {
        PromptGuard::limited(lock, MAX_PROMPTS, WINDOW_SECONDS)
    }

    pub fn limited(lock: Box<dyn PromptLock>, max_prompts: usize, per_seconds: i64) -> PromptGuard {
        PromptGuard { lock, max_prompts, per_seconds, state: Mutex::new(State { open: false, recent: Vec::new() }) }
    }

    // a panic under this mutex leaves the two fields whole: each is written in one assignment
    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Runs `prompt` as the one open prompt at `now` (epoch seconds), or refuses without running it.
    pub fn guarded<T>(&self, now: i64, prompt: impl FnOnce() -> Checked<T>) -> Checked<T> {
        let (_held, _open) = {
            let mut state = self.state();
            let refused = || Refusal::new("prompt_refused");
            if state.open {
                return Err(refused());
            }
            state.recent.retain(|at| now - at < self.per_seconds);
            if state.recent.len() >= self.max_prompts {
                return Err(refused());
            }
            let held = self.lock.acquire()?;
            state.recent.push(now);
            state.open = true;
            (held, Open(self))
        };
        prompt()
    }
}
