//! Thread-local mutation points; compiled only into unit tests.
use std::cell::RefCell;

type Hook = Box<dyn FnMut(&str, Option<&std::ffi::CStr>)>;
thread_local! {
    static HOOK: RefCell<Option<Hook>> = RefCell::new(None);
}

pub(crate) fn run(stage: &str) {
    call(stage, None);
}

pub(crate) fn named(stage: &str, name: &std::ffi::CStr) {
    call(stage, Some(name));
}

fn call(stage: &str, name: Option<&std::ffi::CStr>) {
    HOOK.with_borrow_mut(|hook| {
        if let Some(hook) = hook {
            hook(stage, name);
        }
    });
}

pub(crate) fn during(
    action: impl FnMut(&str, Option<&std::ffi::CStr>) + 'static,
    test: impl FnOnce(),
) {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            HOOK.with_borrow_mut(|hook| *hook = None);
        }
    }
    HOOK.with_borrow_mut(|hook| {
        assert!(hook.is_none());
        *hook = Some(Box::new(action));
    });
    let _reset = Reset;
    test();
}
