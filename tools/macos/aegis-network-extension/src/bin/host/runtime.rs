use super::*;

/// The single activation request of this process. Delegate callbacks
/// arrive on the main queue; the lock only makes the shared state sound.
pub(super) static ACTIVATION: Mutex<Option<ActivationTracker>> = Mutex::new(None);

pub(super) fn activation() -> MutexGuard<'static, Option<ActivationTracker>> {
    ACTIVATION
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// The single deactivation request of this process (S21). A process
/// installs at most one of `ACTIVATION` and `DEACTIVATION`.
pub(super) static DEACTIVATION: Mutex<Option<DeactivationTracker>> = Mutex::new(None);

pub(super) fn deactivation() -> MutexGuard<'static, Option<DeactivationTracker>> {
    DEACTIVATION
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn stop_if_settled(settled: bool) {
    if settled {
        unsafe { CFRunLoopStop(CFRunLoopGetMain()) };
    }
}

define_class!(
    #[unsafe(super(NSObject))]
    #[name = "AegisSystemExtensionApprovalDelegate"]
    pub(super) struct ApprovalDelegate;
    unsafe impl NSObjectProtocol for ApprovalDelegate {}
    unsafe impl OSSystemExtensionRequestDelegate for ApprovalDelegate {
        #[unsafe(method(requestNeedsUserApproval:))]
        fn needs_approval(&self, _request: &OSSystemExtensionRequest) {
            eprintln!(
                "System Settings approval required; no automatic approval. Waiting at most {ACTIVATION_TIMEOUT_SECS}s."
            );
            if let Some(t) = activation().as_mut() {
                t.needs_user_approval();
            }
            if let Some(t) = deactivation().as_mut() {
                t.needs_user_approval();
            }
        }
        #[unsafe(method(request:didFinishWithResult:))]
        fn finish(
            &self,
            _request: &OSSystemExtensionRequest,
            result: OSSystemExtensionRequestResult,
        ) {
            let deactivating = deactivation().as_mut().map(|t| t.finished(result.0));
            let settled = match deactivating {
                Some(settled) => {
                    eprintln!("Deactivation request finished.");
                    settled
                }
                None => {
                    eprintln!("Activation request finished; tunnel readiness is separate.");
                    activation().as_mut().is_some_and(|t| t.finished(result.0))
                }
            };
            stop_if_settled(settled);
        }
        #[unsafe(method(request:didFailWithError:))]
        fn failure(&self, _request: &OSSystemExtensionRequest, error: &NSError) {
            let domain = error.domain();
            let sysext = unsafe { &*domain == OSSystemExtensionErrorDomain };
            let (name, code) = (domain.to_string(), error.code());
            let deactivating = deactivation()
                .as_mut()
                .map(|t| t.failed(sysext, &name, code));
            let settled = match deactivating {
                Some(settled) => {
                    eprintln!("Deactivation request failed.");
                    settled
                }
                None => {
                    eprintln!("Activation request failed.");
                    activation()
                        .as_mut()
                        .is_some_and(|t| t.failed(sysext, &name, code))
                }
            };
            stop_if_settled(settled);
        }
        #[unsafe(method(request:actionForReplacingExtension:withExtension:))]
        fn replace(
            &self,
            _request: &OSSystemExtensionRequest,
            existing: &OSSystemExtensionProperties,
            incoming: &OSSystemExtensionProperties,
        ) -> OSSystemExtensionReplacementAction {
            let (existing_id, existing_version, incoming_id, incoming_version) = unsafe {
                (
                    existing.bundleIdentifier().to_string(),
                    existing.bundleVersion().to_string(),
                    incoming.bundleIdentifier().to_string(),
                    incoming.bundleVersion().to_string(),
                )
            };
            // Replace only with a numerically newer CFBundleVersion of
            // this provider; equal, lower, malformed, foreign or an
            // untracked request cancels.
            let decision = activation().as_mut().map(|t| {
                t.replacement(
                    &existing_id,
                    &existing_version,
                    &incoming_id,
                    &incoming_version,
                )
            });
            match decision {
                Some(ReplacementDecision::Replace) => {
                    eprintln!("Replacing the active extension with a newer CFBundleVersion.");
                    OSSystemExtensionReplacementAction::Replace
                }
                Some(ReplacementDecision::Cancel(reason)) => {
                    eprintln!("Replacement cancelled: {reason}.");
                    OSSystemExtensionReplacementAction::Cancel
                }
                None => OSSystemExtensionReplacementAction::Cancel,
            }
        }
    }
);

#[repr(C)]
pub(super) struct OpaqueRunLoop {
    _private: [u8; 0],
}
#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    pub(super) static kCFRunLoopDefaultMode: *const std::ffi::c_void;
    pub(super) fn CFRunLoopRun();
    pub(super) fn CFRunLoopGetMain() -> *mut OpaqueRunLoop;
    pub(super) fn CFRunLoopStop(rl: *mut OpaqueRunLoop);
    pub(super) fn CFRunLoopRunInMode(
        mode: *const std::ffi::c_void,
        seconds: f64,
        return_after_source_handled: u8,
    ) -> i32;
}
/// `kCFRunLoopRunFinished`: the mode has no sources or timers.
pub(super) const RUN_LOOP_FINISHED: i32 = 1;

/// The one result (stdout line and exit code) of this process's bounded
/// profile or XPC verb.
pub(super) static RESULT: ResultClaim = ResultClaim::new();

/// A completion prints and exits only after claiming the result.
/// When the watchdog claimed it first, the completion prints nothing and
/// waits for the watchdog's exit.
pub(super) fn claim_result() {
    if !RESULT.claim() {
        loop {
            std::thread::park();
        }
    }
}

/// Every profile verb is bounded by its operation's one deadline (30 s
/// from `Operation::begin`, terms query included); on expiry a dispatched
/// preference change is an unknown result, never success. A completion
/// that already claimed the result keeps it: the watchdog then prints
/// nothing.
pub(super) fn watchdog(
    operation: &aegis_network_extension::manager::Operation,
    stdout_line: String,
) {
    let owner = operation.clone();
    std::thread::spawn(move || {
        std::thread::sleep(owner.remaining());
        owner.cancel();
        if !RESULT.claim() {
            return;
        }
        println!("{stdout_line}");
        eprintln!("profile operation expired; pending result unknown");
        std::process::exit(2);
    });
}

pub(super) fn run_profile_loop() -> ! {
    unsafe { CFRunLoopRun() };
    // Every completion exits; a returning run loop is never a result.
    eprintln!("run loop returned without a profile result");
    std::process::exit(2);
}
