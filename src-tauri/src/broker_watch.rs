//! Keeps this desktop's broker alive and keeps watching the port after the first start.
//!
//! The start used to run once. A port held by someone else stayed "not ours" for the whole run, and
//! a broker that ended (the daemon ends with code 75 when it sees a swapped install) was never
//! started again, so every pairing was refused with START_KEY_VAULT_DESKTOP.

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::broker::{
    listener_on, BrokerChildState, BrokerStatus, Listener, OwnedBroker, StartOptions,
};

pub struct WatchConfig {
    pub script: Option<PathBuf>,
    pub port: u16,
    pub token: Box<dyn Fn() -> Result<String, String> + Send + Sync>,
    /// Extra environment for the broker command (a deployment setting).
    pub extra_env: Vec<(String, String)>,
    /// Called on every change of the status; the flag is true for the first one.
    pub on_status: Box<dyn Fn(&BrokerStatus, bool) + Send + Sync>,
    /// Called when the watching thread ends, however it ends.
    pub on_end: Box<dyn Fn() + Send + Sync>,
}

/// A broker that ran at least this long before it ended is not a start-up loop; the wait starts over.
const STABLE_RUN: Duration = Duration::from_secs(30);
/// How often the watcher looks at its own broker or at the port. Both reads are a single OS call.
const WATCH_TICK: Duration = Duration::from_secs(1);
const LONGEST_WAIT: u64 = 60;

pub struct Watch {
    script: Option<PathBuf>,
    port: u16,
    token: Box<dyn Fn() -> Result<String, String> + Send + Sync>,
    extra_env: Vec<(String, String)>,
    on_status: Box<dyn Fn(&BrokerStatus, bool) + Send + Sync>,
    on_end: Box<dyn Fn() + Send + Sync>,
    /// The broker this desktop started, if it runs now.
    child: BrokerChildState,
    status: Mutex<Option<BrokerStatus>>,
    /// Set once, by `shutdown`. Also ends a start in progress.
    stop: AtomicBool,
    sleep: Mutex<()>,
    wake: Condvar,
    done: Mutex<bool>,
    done_changed: Condvar,
}

impl Watch {
    pub fn start(config: WatchConfig) -> Arc<Self> {
        let watch = Arc::new(Self {
            script: config.script,
            port: config.port,
            token: config.token,
            extra_env: config.extra_env,
            on_status: config.on_status,
            on_end: config.on_end,
            child: BrokerChildState::new(None),
            status: Mutex::new(None),
            stop: AtomicBool::new(false),
            sleep: Mutex::new(()),
            wake: Condvar::new(),
            done: Mutex::new(false),
            done_changed: Condvar::new(),
        });
        let running = watch.clone();
        std::thread::Builder::new()
            .name("key-vault-broker-watch".into())
            .spawn(move || {
                struct Finish(Arc<Watch>);
                impl Drop for Finish {
                    fn drop(&mut self) {
                        *self.0.done.lock().unwrap_or_else(|error| error.into_inner()) = true;
                        self.0.done_changed.notify_all();
                        (self.0.on_end)();
                    }
                }
                let _finish = Finish(running.clone());
                running.run();
            })
            .expect("the broker watch thread could not be created");
        watch
    }

    pub fn status(&self) -> Option<BrokerStatus> {
        self.status.lock().unwrap_or_else(|error| error.into_inner()).clone()
    }

    pub fn owned_pid(&self) -> Option<u32> {
        self.child
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .as_ref()
            .map(|child| child.pid())
    }

    /// Stops the broker now (without waiting for a start in progress) and stops watching.
    pub fn shutdown(&self) {
        // The flag first: whoever stores a broker checks it under the slot's lock.
        self.stop.store(true, Ordering::SeqCst);
        {
            let _guard = self.sleep.lock().unwrap_or_else(|error| error.into_inner());
            self.wake.notify_all();
        }
        crate::broker::stop_on_exit(&self.child);
    }

    /// Whether the watching thread has ended, waiting up to `limit`.
    pub fn finished(&self, limit: Duration) -> bool {
        let done = self.done.lock().unwrap_or_else(|error| error.into_inner());
        let (done, _) = self
            .done_changed
            .wait_timeout_while(done, limit, |done| !*done)
            .unwrap_or_else(|error| error.into_inner());
        *done
    }

    fn stopped(&self) -> bool {
        self.stop.load(Ordering::SeqCst)
    }

    /// Sleeps up to `limit`; true when the watch was told to stop meanwhile.
    fn wait_stop(&self, limit: Duration) -> bool {
        let guard = self.sleep.lock().unwrap_or_else(|error| error.into_inner());
        let _ = self
            .wake
            .wait_timeout_while(guard, limit, |_| !self.stopped())
            .unwrap_or_else(|error| error.into_inner());
        self.stopped()
    }

    /// Keeps a started broker; false (and the broker is stopped) when the desktop is already ending.
    fn keep(&self, child: Option<OwnedBroker>) -> bool {
        let mut slot = self.child.lock().unwrap_or_else(|error| error.into_inner());
        if self.stopped() {
            drop(slot);
            drop(child);
            return false;
        }
        *slot = child;
        true
    }

    fn publish(&self, status: BrokerStatus, first: bool) {
        let changed = {
            let mut current = self.status.lock().unwrap_or_else(|error| error.into_inner());
            let changed = current.as_ref() != Some(&status);
            *current = Some(status.clone());
            changed
        };
        if first || changed {
            (self.on_status)(&status, first);
        }
    }

    fn run(&self) {
        let mut failures = 0_u32;
        let mut first = true;
        while !self.stopped() {
            let (status, child) = crate::broker::ensure_with(
                self.script.as_deref(),
                self.port,
                (self.token)(),
                &StartOptions {
                    extra_env: &self.extra_env,
                    cancel: &self.stop,
                },
            );
            let began = Instant::now();
            let owned = child.is_some();
            if !self.keep(child) {
                return;
            }
            if !owned && first {
                crate::broker::remember_launch_identity(self.script.as_deref());
            }
            self.publish(status.clone(), first);
            first = false;
            if owned {
                let Some(reason) = self.wait_for_child_to_end() else {
                    return;
                };
                failures = failures_after_run(began.elapsed(), failures);
                drop(self.child.lock().unwrap_or_else(|error| error.into_inner()).take());
                self.publish(
                    BrokerStatus {
                        running: false,
                        owned: false,
                        failure: Some(reason),
                        blocker: None,
                        ..status
                    },
                    false,
                );
                let wait = restart_delay(failures);
                failures = failures.saturating_add(1);
                if self.wait_stop(wait) {
                    return;
                }
            } else if status.running || status.blocker.is_some() {
                // Someone else holds the port: leave them alone, and start the moment it is free.
                if !self.wait_for_port_to_be_free(status) {
                    return;
                }
            } else {
                let wait = restart_delay(failures);
                failures = failures.saturating_add(1);
                if self.wait_stop(wait) {
                    return;
                }
            }
        }
    }

    /// Why the broker ended, or None when the desktop is ending.
    fn wait_for_child_to_end(&self) -> Option<String> {
        loop {
            if self.wait_stop(WATCH_TICK) {
                return None;
            }
            let mut slot = self.child.lock().unwrap_or_else(|error| error.into_inner());
            match slot.as_mut()?.try_exit() {
                Ok(None) => {}
                Ok(Some(status)) => return Some(format!("broker が終了しました ({status})")),
                Err(error) => return Some(error),
            }
        }
    }

    /// False when the desktop is ending; true once the port has no listener.
    fn wait_for_port_to_be_free(&self, mut status: BrokerStatus) -> bool {
        loop {
            if self.wait_stop(WATCH_TICK) {
                return false;
            }
            match listener_on(self.port) {
                Listener::Free => return true,
                Listener::Held(blocker) => {
                    if status.blocker.as_ref() != Some(&blocker) {
                        status.blocker = Some(blocker);
                        self.publish(status.clone(), false);
                    }
                }
                // The table cannot be read: ask the broker's own health route instead.
                Listener::Unknown => {
                    if !crate::broker::broker_alive(self.port) {
                        return true;
                    }
                }
            }
        }
    }
}

/// How long to wait before the next start after `failures` starts or runs in a row ended badly.
pub fn restart_delay(failures: u32) -> Duration {
    Duration::from_secs((1_u64 << failures.min(6)).min(LONGEST_WAIT))
}

/// The failure count after a broker that ran for `ran` ended: a long run starts over.
pub fn failures_after_run(ran: Duration, failures: u32) -> u32 {
    if ran >= STABLE_RUN {
        0
    } else {
        failures
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    use crate::broker::tests::{kill_pid, process_alive, wait_until, RealBrokerTrial};
    use crate::broker::broker_alive;
    use std::net::{Ipv4Addr, TcpListener};
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Mutex;
    use std::time::Instant;

    #[test]
    fn the_wait_grows_from_one_second_to_a_minute_and_stays() {
        let waits: Vec<u64> = (0..9).map(|n| restart_delay(n).as_secs()).collect();
        assert_eq!(waits, [1, 2, 4, 8, 16, 32, 60, 60, 60]);
        assert_eq!(restart_delay(u32::MAX).as_secs(), 60);
    }

    #[test]
    fn a_broker_that_ran_long_starts_the_wait_over_but_a_short_run_does_not() {
        assert_eq!(failures_after_run(Duration::from_secs(3600), 5), 0);
        assert_eq!(failures_after_run(Duration::from_secs(2), 5), 5);
    }

    struct Seen {
        statuses: Mutex<Vec<(BrokerStatus, bool)>>,
        calls: AtomicUsize,
    }

    fn watch_for(trial: &RealBrokerTrial, script: PathBuf) -> (Arc<Watch>, Arc<Seen>) {
        let seen = Arc::new(Seen {
            statuses: Mutex::new(Vec::new()),
            calls: AtomicUsize::new(0),
        });
        let recorder = seen.clone();
        let token = trial.token();
        let watch = Watch::start(WatchConfig {
            script: Some(script),
            port: trial.port(),
            token: Box::new(move || Ok(token.clone())),
            extra_env: trial.extra_env(),
            on_status: Box::new(move |status, first| {
                recorder.calls.fetch_add(1, Ordering::SeqCst);
                recorder.statuses.lock().unwrap().push((status.clone(), first));
            }),
            on_end: Box::new(|| {}),
        });
        (watch, seen)
    }

    fn owned(watch: &Watch) -> bool {
        watch.status().is_some_and(|status| status.owned && status.running)
    }

    #[test]
    #[ignore = "build the broker with npm ci and npm run build in ../broker first"]
    fn a_port_held_by_someone_else_is_named_then_taken_over_within_ten_seconds_of_being_freed() {
        let trial = RealBrokerTrial::new();
        let holder = TcpListener::bind((Ipv4Addr::LOCALHOST, trial.port())).expect("hold the port");
        let (watch, seen) = watch_for(&trial, trial.script().to_path_buf());

        assert!(
            wait_until(Duration::from_secs(30), || watch.status().is_some()),
            "no status after the first start"
        );
        let status = watch.status().unwrap();
        assert!(!status.owned);
        let blocker = status.blocker.expect("the holder is named");
        assert_eq!(blocker.pid, std::process::id());
        let exe = std::env::current_exe().unwrap();
        assert_eq!(
            blocker.exe.map(|name| name.to_ascii_lowercase()),
            Some(exe.file_name().unwrap().to_string_lossy().to_ascii_lowercase())
        );
        assert!(
            seen.statuses.lock().unwrap().first().is_some_and(|(_, first)| *first),
            "the first status is marked as the first"
        );

        drop(holder);
        let freed = Instant::now();
        let taken = wait_until(Duration::from_secs(10), || owned(&watch));
        let waited = freed.elapsed();
        watch.shutdown();
        assert!(taken, "the broker was not started within 10 s of the port being freed ({waited:?})");
        assert!(watch.finished(Duration::from_secs(10)));
        let statuses = seen.statuses.lock().unwrap();
        assert!(statuses.iter().filter(|(_, first)| *first).count() == 1);
        assert!(statuses.last().is_some_and(|(status, _)| status.blocker.is_none()));
    }

    #[test]
    #[ignore = "build the broker with npm ci and npm run build in ../broker first"]
    fn a_broker_ended_from_outside_is_started_again() {
        let trial = RealBrokerTrial::new();
        let (watch, _seen) = watch_for(&trial, trial.script().to_path_buf());
        assert!(wait_until(Duration::from_secs(60), || owned(&watch)));
        let first = watch.owned_pid().expect("owned broker has a pid");
        kill_pid(first);
        let again = wait_until(Duration::from_secs(30), || {
            owned(&watch) && watch.owned_pid().is_some_and(|pid| pid != first) && broker_alive(trial.port())
        });
        let second = watch.owned_pid();
        watch.shutdown();
        assert!(again, "the broker was not started again after it was ended from outside");
        assert!(!process_alive(first));
        assert!(second.is_some());
    }

    #[test]
    #[ignore = "build the broker with npm ci and npm run build in ../broker first"]
    fn shutting_down_stops_the_broker_and_nothing_starts_it_again() {
        let trial = RealBrokerTrial::new();
        let (watch, _seen) = watch_for(&trial, trial.script().to_path_buf());
        assert!(wait_until(Duration::from_secs(60), || owned(&watch)));
        let pid = watch.owned_pid().unwrap();
        watch.shutdown();
        assert!(!process_alive(pid) || wait_until(Duration::from_secs(5), || !process_alive(pid)));
        assert!(watch.finished(Duration::from_secs(10)), "the watching thread kept running");
        // Nothing may answer afterwards, however long the watcher would have waited to restart.
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(3) {
            assert!(!broker_alive(trial.port()), "a broker answered after shutdown");
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    #[test]
    #[ignore = "build the broker with npm ci and npm run build in ../broker first"]
    fn shutting_down_during_a_slow_start_does_not_wait_for_it_and_leaves_nothing() {
        let trial = RealBrokerTrial::new();
        let daemon = trial.script().canonicalize().expect("resolve broker daemon");
        let url = format!(
            "file:///{}",
            daemon.to_string_lossy().trim_start_matches(r"\\?\").replace('\\', "/")
        );
        let slow = trial.root().join("slow-daemon.mjs");
        std::fs::write(&slow, format!("setTimeout(() => {{ import({url:?}) }}, 6000)\n")).unwrap();
        let (watch, _seen) = watch_for(&trial, slow);
        let log = trial.root().join("broker.log");
        assert!(wait_until(Duration::from_secs(20), || log.is_file()), "the broker was never launched");
        let began = Instant::now();
        watch.shutdown();
        assert!(watch.finished(Duration::from_secs(5)), "shutdown waited for the start");
        assert!(began.elapsed() < Duration::from_secs(5));
        // The slow broker would answer at about 6 s; it must be gone, not merely late.
        std::thread::sleep(Duration::from_secs(9));
        assert!(!broker_alive(trial.port()), "a broker the desktop was starting survived shutdown");
    }
}
