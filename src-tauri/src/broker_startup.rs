//! Starts the broker off the main thread.
//!
//! Tauri runs `setup` on the main thread and the page's assets wait for it to return, so the
//! 1.3 s the broker took to come up was 1.3 s of white window (startup-timing.log, 0.1.41).
//! `setup` now only hands the work to a thread; the commands that talk to the broker wait on
//! the gate below instead, and they run off the main thread so the wait never freezes the window.

use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};

/// A one-way gate: closed until `open`, then open for good.
pub struct StartupGate {
    opened: Mutex<bool>,
    changed: Condvar,
}

impl StartupGate {
    pub const fn new() -> Self {
        Self {
            opened: Mutex::new(false),
            changed: Condvar::new(),
        }
    }

    /// Opens the gate and releases every waiter. Opening twice is harmless.
    pub fn open(&self) {
        let mut opened = self.opened.lock().unwrap_or_else(|error| error.into_inner());
        *opened = true;
        self.changed.notify_all();
    }

    #[cfg(test)]
    pub fn is_open(&self) -> bool {
        *self.opened.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Waits until the gate opens or `limit` passes. Returns whether it opened.
    pub fn wait(&self, limit: Duration) -> bool {
        let deadline = Instant::now() + limit;
        let mut opened = self.opened.lock().unwrap_or_else(|error| error.into_inner());
        while !*opened {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            opened = self
                .changed
                .wait_timeout(opened, deadline - now)
                .unwrap_or_else(|error| error.into_inner())
                .0;
        }
        true
    }
}

/// Opens once the broker is up (or has failed to come up) and the signing pairing is prepared.
static BROKER_READY: StartupGate = StartupGate::new();

/// Covers a usual start. The broker itself may take longer (broker.rs START_WAIT); a command that
/// runs out of this wait reports the broker as unreachable, and works once the start has ended.
pub const READY_WAIT: Duration = Duration::from_secs(20);

static STATUS: Mutex<Option<crate::broker::BrokerStatus>> = Mutex::new(None);

/// Records how the start went, before the gate opens.
pub fn set_status(status: crate::broker::BrokerStatus) {
    *STATUS.lock().unwrap_or_else(|error| error.into_inner()) = Some(status);
}

/// How the start went, or None while it has not finished.
pub fn status() -> Option<crate::broker::BrokerStatus> {
    STATUS.lock().unwrap_or_else(|error| error.into_inner()).clone()
}

/// Called first by every command that talks to the broker. A timeout is not an error here:
/// the command goes on and reports the broker's own failure, which says more than "timed out".
pub fn wait_until_ready() {
    BROKER_READY.wait(READY_WAIT);
}

/// Opens the broker gate. The watch calls it after the first start attempt, and again when its
/// thread ends, so nothing waits the full `READY_WAIT` for a start that already ended.
pub fn open_ready() {
    BROKER_READY.open();
}

#[cfg(test)]
fn begin_with_gate<F>(gate: &'static StartupGate, work: F) -> std::thread::JoinHandle<()>
where
    F: FnOnce() + Send + 'static,
{
    std::thread::Builder::new()
        .name("key-vault-broker-start".into())
        .spawn(move || {
            struct OpenOnDrop(&'static StartupGate);
            impl Drop for OpenOnDrop {
                fn drop(&mut self) {
                    self.0.open();
                }
            }
            let _open = OpenOnDrop(gate);
            work();
        })
        .expect("the broker start thread could not be created")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    #[test]
    fn a_closed_gate_waits_out_its_limit_and_says_it_did_not_open() {
        static GATE: StartupGate = StartupGate::new();
        let started = Instant::now();
        assert!(!GATE.wait(Duration::from_millis(120)));
        assert!(started.elapsed() >= Duration::from_millis(120));
    }

    #[test]
    fn begin_returns_before_the_work_ends_and_the_gate_opens_when_it_does() {
        static GATE: StartupGate = StartupGate::new();
        let started = Instant::now();
        let handle = begin_with_gate(&GATE, || std::thread::sleep(Duration::from_millis(400)));
        // The caller (setup on the main thread) must not carry the work's time.
        assert!(started.elapsed() < Duration::from_millis(100), "{:?}", started.elapsed());
        assert!(!GATE.is_open());
        assert!(GATE.wait(Duration::from_secs(5)));
        assert!(started.elapsed() >= Duration::from_millis(400));
        handle.join().unwrap();
    }

    #[test]
    fn every_waiter_sees_what_the_work_left_behind_once_the_gate_opens() {
        static GATE: StartupGate = StartupGate::new();
        let left = Arc::new(AtomicBool::new(false));
        let waiters: Vec<_> = (0..4)
            .map(|_| {
                let left = left.clone();
                std::thread::spawn(move || GATE.wait(Duration::from_secs(5)) && left.load(Ordering::SeqCst))
            })
            .collect();
        let writer = left.clone();
        begin_with_gate(&GATE, move || {
            std::thread::sleep(Duration::from_millis(150));
            writer.store(true, Ordering::SeqCst);
        });
        for waiter in waiters {
            assert!(waiter.join().unwrap());
        }
    }

    #[test]
    fn a_start_that_panics_still_opens_the_gate() {
        static GATE: StartupGate = StartupGate::new();
        let handle = begin_with_gate(&GATE, || panic!("the broker start failed"));
        assert!(GATE.wait(Duration::from_secs(5)));
        assert!(handle.join().is_err());
    }
}
