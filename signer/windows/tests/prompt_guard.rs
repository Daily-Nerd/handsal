//! SG-10: the signer limits prompt frequency and never runs while another of its prompts is open. The twins of the
//! Swift signer's `PromptGuardTests`; the tests of its lock file belong to the platform that supplies the lock.

mod common;

use common::signer::Lock;
use handsal_core::prompt_guard::{PromptGuard, MAX_PROMPTS, WINDOW_SECONDS};
use handsal_core::value::{Checked, Refusal};
use std::sync::atomic::Ordering;

fn guard(lock: &Lock, max: usize) -> PromptGuard {
    PromptGuard::limited(Box::new(lock.clone()), max, 60)
}

fn busy() -> Checked<i32> {
    Err(Refusal::new("prompt_refused"))
}

#[test]
fn a_second_prompt_while_one_is_open_is_refused() {
    let lock = Lock::default();
    let (first, second) = (guard(&lock, 100), guard(&lock, 100));
    let value = first.guarded(0, || {
        assert_eq!(second.guarded(0, || -> Checked<i32> { panic!("ran") }), busy());
        Ok(7)
    });
    assert_eq!(value, Ok(7));
    // once the first prompt is closed the lock is free again, for either guard
    assert_eq!(second.guarded(0, || Ok(1)), Ok(1));
    assert_eq!(first.guarded(0, || Ok(2)), Ok(2));
}

#[test]
fn the_same_guard_is_not_reentrant() {
    let lock = Lock::default();
    let one = guard(&lock, 100);
    let outer: Checked<()> = one.guarded(0, || {
        // the lock is free again here, so only the guard itself can refuse
        lock.held.store(false, Ordering::SeqCst);
        assert_eq!(one.guarded(0, || Ok(0)), busy());
        Ok(())
    });
    assert_eq!(outer, Ok(()));
}

#[test]
fn a_failing_prompt_releases_the_lock() {
    let lock = Lock::default();
    let one = guard(&lock, 100);
    assert_eq!(one.guarded(0, || -> Checked<i32> { Err(Refusal::new("user_cancel")) }), Err(Refusal::new("user_cancel")));
    assert!(!lock.held.load(Ordering::SeqCst));
    assert_eq!(one.guarded(0, || Ok(3)), Ok(3));
}

#[test]
fn prompts_are_rate_limited_per_process() {
    let lock = Lock::default();
    let one = guard(&lock, 3);
    for _ in 0..3 {
        assert_eq!(one.guarded(0, || Ok(1)), Ok(1));
    }
    assert_eq!(one.guarded(0, || -> Checked<i32> { panic!("ran") }), busy());
    assert_eq!(one.guarded(59, || Ok(1)), busy());
    assert_eq!(one.guarded(61, || Ok(1)), Ok(1));
}

#[test]
fn the_rate_window_ends_exactly_at_its_length() {
    let one = PromptGuard::new(Box::new(Lock::default()));
    for _ in 0..MAX_PROMPTS {
        assert_eq!(one.guarded(0, || Ok(1)), Ok(1));
    }
    assert_eq!(one.guarded(WINDOW_SECONDS - 1, || Ok(1)), busy());
    assert_eq!(one.guarded(WINDOW_SECONDS, || Ok(1)), Ok(1));
}

#[test]
fn a_refused_prompt_does_not_count_against_the_limit() {
    let lock = Lock::default();
    let one = guard(&lock, 2);
    assert_eq!(one.guarded(0, || Ok(1)), Ok(1));
    lock.held.store(true, Ordering::SeqCst);
    assert_eq!(one.guarded(0, || Ok(1)), busy());
    lock.held.store(false, Ordering::SeqCst);
    assert_eq!(one.guarded(0, || Ok(1)), Ok(1));
}

#[test]
fn a_lock_that_cannot_be_taken_is_internal() {
    let lock = Lock::default();
    lock.broken.store(true, Ordering::SeqCst);
    assert_eq!(guard(&lock, 5).guarded(0, || Ok(1)), Err(Refusal::new("internal")));
}

/// The defaults of a signer: 5 prompts in 60 seconds.
#[test]
fn a_burst_beyond_the_rate_is_refused() {
    let one = PromptGuard::new(Box::new(Lock::default()));
    for _ in 0..5 {
        assert_eq!(one.guarded(0, || Ok(1)), Ok(1));
    }
    assert_eq!(one.guarded(0, || Ok(1)), busy());
}
