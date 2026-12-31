//! SG-10 across the calls of one process: one guard, held by the library. This file is its own process, and one
//! test, because the guard is the process's.

mod support;

use handsal_core::prompt_guard::MAX_PROMPTS;
use support::*;

#[test]
fn one_prompt_at_a_time_and_a_limit_for_the_process() {
    let fake = Fake::new("guard");
    assert_eq!(text(&call(&fake, "keygen", KEYGEN))[0], "ok");
    let sign = |subject: &str| text(&call(&fake, "sign", &person_input(subject)));

    // the lock is a file of the platform's directory, so a signer in another process of the app is held out too
    let path = format!("{}/{}", fake.directory, handsal_ffi::PROMPT_LOCK_FILE);
    let held = std::fs::File::options().create(true).append(true).open(path).unwrap();
    held.lock().unwrap();
    assert_eq!(sign("ruling-0"), ["refused", "prompt_refused"]);
    assert!(fake.prompts().is_empty() && fake.shown().len() == 1, "only the key line of keygen was shown");
    drop(held);

    let (is_open, release) = fake.hold_the_prompt();
    std::thread::scope(|scope| {
        let open = scope.spawn(|| sign("ruling-1"));
        is_open.recv().unwrap();
        let shown = fake.shown().len();
        assert_eq!(sign("ruling-2"), ["refused", "prompt_refused"]);
        assert_eq!(fake.shown().len(), shown, "a refused prompt shows nothing");
        release.send(()).unwrap();
        assert_eq!(open.join().unwrap()[0], "ok");
    });
    for _ in 1..MAX_PROMPTS {
        assert_eq!(sign("ruling-3")[0], "ok");
    }
    assert_eq!(sign("ruling-4"), ["refused", "prompt_refused"]);
}
