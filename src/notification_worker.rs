//! Bounded, multi-connection notification background workers.
//!
//! Each worker owns its SQLite connection. Shutdown prevents new claims,
//! wakes idle workers immediately, and lets in-flight dispatches finish.

use std::{
    collections::BTreeMap,
    path::Path,
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use thiserror::Error;

use crate::{
    notification_adapter_host::{NotificationAdapterProcessSpec, NotificationCredentialResolver},
    notification_dispatcher::{
        NotificationDispatchError, NotificationDispatchPolicy, NotificationDispatchResult,
        dispatch_one_notification,
    },
    storage::{SqliteStore, StoreError},
};

pub const MAX_NOTIFICATION_WORKERS: usize = 32;
pub const MIN_NOTIFICATION_WORKER_POLL_INTERVAL: Duration = Duration::from_millis(10);
pub const MAX_NOTIFICATION_WORKER_POLL_INTERVAL: Duration = Duration::from_secs(60);

/// Injectable clock so worker scheduling can be tested without wall-clock dependence.
pub trait NotificationWorkerClock: Send + Sync {
    fn now_unix_seconds(&self) -> Result<u64, NotificationWorkerError>;
}

#[derive(Debug, Clone, Copy, Default)]
pub struct SystemNotificationWorkerClock;

impl NotificationWorkerClock for SystemNotificationWorkerClock {
    fn now_unix_seconds(&self) -> Result<u64, NotificationWorkerError> {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|duration| duration.as_secs())
            .map_err(|_| NotificationWorkerError::ClockUnavailable)
    }
}

/// Cloneable signal. Requesting shutdown wakes idle workers immediately.
#[derive(Clone, Default)]
pub struct NotificationWorkerShutdown {
    state: Arc<(Mutex<bool>, Condvar)>,
}

impl NotificationWorkerShutdown {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn request_shutdown(&self) {
        let (lock, wake) = &*self.state;
        let mut requested = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        *requested = true;
        wake.notify_all();
    }

    pub fn is_requested(&self) -> bool {
        let (lock, _) = &*self.state;
        *lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn wait_or_shutdown(&self, duration: Duration) -> bool {
        let (lock, wake) = &*self.state;
        let requested = lock.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        if *requested {
            return true;
        }
        let (requested, _) = wake
            .wait_timeout(requested, duration)
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *requested
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotificationWorkerOptions {
    pub concurrency: usize,
    pub idle_poll_interval: Duration,
    pub dispatch_policy: NotificationDispatchPolicy,
}

impl Default for NotificationWorkerOptions {
    fn default() -> Self {
        Self {
            concurrency: 2,
            idle_poll_interval: Duration::from_secs(1),
            dispatch_policy: NotificationDispatchPolicy::default(),
        }
    }
}

impl NotificationWorkerOptions {
    pub fn validate(&self) -> Result<(), NotificationWorkerError> {
        if self.concurrency == 0
            || self.concurrency > MAX_NOTIFICATION_WORKERS
            || self.idle_poll_interval < MIN_NOTIFICATION_WORKER_POLL_INTERVAL
            || self.idle_poll_interval > MAX_NOTIFICATION_WORKER_POLL_INTERVAL
        {
            return Err(NotificationWorkerError::InvalidOptions);
        }
        self.dispatch_policy
            .validate()
            .map_err(NotificationWorkerError::Dispatch)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NotificationWorkerReport {
    pub workers_started: usize,
    pub completed_deliveries: u64,
    pub empty_polls: u64,
}

/// Run until shutdown. Each worker opens its own SQLite connection. Shutdown
/// prevents new claims but does not interrupt an in-flight adapter process;
/// that dispatch completes or reaches its configured timeout first.
///
/// A worker failure stops the pool, wakes idle workers, and joins all threads.
/// Delivery remains at-least-once; adapters must use the stable intent ID for
/// provider-side idempotency.
pub fn run_notification_workers(
    database_path: impl AsRef<Path>,
    worker_id_prefix: &str,
    options: NotificationWorkerOptions,
    adapters_by_channel: Arc<BTreeMap<String, NotificationAdapterProcessSpec>>,
    resolver: Arc<dyn NotificationCredentialResolver + Send + Sync>,
    clock: Arc<dyn NotificationWorkerClock>,
    shutdown: NotificationWorkerShutdown,
) -> Result<NotificationWorkerReport, NotificationWorkerError> {
    options.validate()?;
    if worker_id_prefix.trim().is_empty()
        || worker_id_prefix.len() > 160
        || worker_id_prefix.bytes().any(|byte| byte.is_ascii_control())
    {
        return Err(NotificationWorkerError::InvalidWorkerIdPrefix);
    }

    let database_path = database_path.as_ref();
    // Open connections serially before starting threads. SQLite's journal-mode
    // initialization is not safe to race across fresh connections on Windows.
    let mut worker_stores = Vec::with_capacity(options.concurrency);
    for _ in 0..options.concurrency {
        worker_stores.push(SqliteStore::open(database_path)?);
    }

    let stop_after_error = Arc::new(AtomicBool::new(false));
    let mut handles = Vec::with_capacity(options.concurrency);

    for (index, store) in worker_stores.into_iter().enumerate() {
        let worker_id = format!("{worker_id_prefix}-{index}");
        let worker_options = options.clone();
        let adapters = Arc::clone(&adapters_by_channel);
        let credentials = Arc::clone(&resolver);
        let worker_clock = Arc::clone(&clock);
        let worker_shutdown = shutdown.clone();
        let internal_stop = Arc::clone(&stop_after_error);
        let spawn_shutdown = shutdown.clone();
        let spawn_stop = Arc::clone(&stop_after_error);
        let handle = thread::Builder::new()
            .name(format!("aseqs-notify-{index}"))
            .spawn(move || {
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    run_worker(
                        store,
                        &worker_id,
                        &worker_options,
                        &adapters,
                        credentials.as_ref(),
                        worker_clock.as_ref(),
                        &worker_shutdown,
                        &internal_stop,
                    )
                }));
                match result {
                    Ok(Ok(stats)) => Ok(stats),
                    Ok(Err(error)) => {
                        spawn_stop.store(true, Ordering::Release);
                        spawn_shutdown.request_shutdown();
                        Err(error)
                    }
                    Err(_) => {
                        spawn_stop.store(true, Ordering::Release);
                        spawn_shutdown.request_shutdown();
                        Err(NotificationWorkerError::WorkerPanicked)
                    }
                }
            });
        match handle {
            Ok(handle) => handles.push(handle),
            Err(_) => {
                stop_after_error.store(true, Ordering::Release);
                shutdown.request_shutdown();
                for handle in handles {
                    let _ = handle.join();
                }
                return Err(NotificationWorkerError::ThreadSpawn);
            }
        }
    }

    let mut report = NotificationWorkerReport {
        workers_started: handles.len(),
        ..NotificationWorkerReport::default()
    };
    let mut first_error = None;
    for handle in handles {
        match handle.join() {
            Ok(Ok(stats)) => {
                report.completed_deliveries =
                    report.completed_deliveries.saturating_add(stats.completed);
                report.empty_polls = report.empty_polls.saturating_add(stats.empty);
            }
            Ok(Err(error)) => {
                if first_error.is_none() {
                    first_error = Some(error);
                }
            }
            Err(_) => {
                shutdown.request_shutdown();
                if first_error.is_none() {
                    first_error = Some(NotificationWorkerError::WorkerPanicked);
                }
            }
        }
    }
    if let Some(error) = first_error {
        return Err(error);
    }
    Ok(report)
}

#[derive(Default)]
struct WorkerStats {
    completed: u64,
    empty: u64,
}

#[allow(clippy::too_many_arguments)]
fn run_worker(
    mut store: SqliteStore,
    worker_id: &str,
    options: &NotificationWorkerOptions,
    adapters: &BTreeMap<String, NotificationAdapterProcessSpec>,
    resolver: &dyn NotificationCredentialResolver,
    clock: &dyn NotificationWorkerClock,
    shutdown: &NotificationWorkerShutdown,
    stop_after_error: &AtomicBool,
) -> Result<WorkerStats, NotificationWorkerError> {
    let mut stats = WorkerStats::default();
    loop {
        if shutdown.is_requested() || stop_after_error.load(Ordering::Acquire) {
            break;
        }
        let now = clock.now_unix_seconds()?;
        match dispatch_one_notification(
            &mut store,
            worker_id,
            now,
            &options.dispatch_policy,
            adapters,
            resolver,
        )? {
            NotificationDispatchResult::Empty => {
                stats.empty = stats.empty.saturating_add(1);
                if shutdown.wait_or_shutdown(options.idle_poll_interval)
                    || stop_after_error.load(Ordering::Acquire)
                {
                    break;
                }
            }
            NotificationDispatchResult::Completed { .. } => {
                stats.completed = stats.completed.saturating_add(1);
            }
        }
    }
    Ok(stats)
}

#[derive(Debug, Error)]
pub enum NotificationWorkerError {
    #[error("notification worker options are invalid")]
    InvalidOptions,
    #[error("notification worker ID prefix is invalid")]
    InvalidWorkerIdPrefix,
    #[error("system clock is unavailable")]
    ClockUnavailable,
    #[error("notification worker thread could not be started")]
    ThreadSpawn,
    #[error("notification worker thread panicked")]
    WorkerPanicked,
    #[error(transparent)]
    Storage(#[from] StoreError),
    #[error(transparent)]
    Dispatch(#[from] NotificationDispatchError),
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::notification_adapter_host::{
        NotificationCredentialError, NotificationCredentialResolver,
    };
    use std::{collections::BTreeMap, sync::Arc, time::Duration};

    struct FixedClock;
    impl NotificationWorkerClock for FixedClock {
        fn now_unix_seconds(&self) -> Result<u64, NotificationWorkerError> {
            Ok(100)
        }
    }

    struct NoCredentials;
    impl NotificationCredentialResolver for NoCredentials {
        fn resolve(
            &self,
            _: &crate::notification_adapter_host::NotificationCredentialRequest,
        ) -> Result<BTreeMap<String, String>, NotificationCredentialError> {
            Err(NotificationCredentialError::BackendUnavailable)
        }
    }

    #[test]
    fn rejects_zero_and_excessive_concurrency() {
        for concurrency in [0, MAX_NOTIFICATION_WORKERS + 1] {
            let options = NotificationWorkerOptions {
                concurrency,
                ..Default::default()
            };
            assert!(matches!(
                options.validate(),
                Err(NotificationWorkerError::InvalidOptions)
            ));
        }
    }

    struct FailingClock;

    impl NotificationWorkerClock for FailingClock {
        fn now_unix_seconds(&self) -> Result<u64, NotificationWorkerError> {
            Err(NotificationWorkerError::ClockUnavailable)
        }
    }

    struct CountingClock(std::sync::atomic::AtomicUsize);

    impl NotificationWorkerClock for CountingClock {
        fn now_unix_seconds(&self) -> Result<u64, NotificationWorkerError> {
            self.0.fetch_add(1, Ordering::SeqCst);
            Ok(100)
        }
    }

    #[test]
    fn worker_failure_stops_pool_and_propagates_error() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("worker-failure.sqlite");
        let shutdown = NotificationWorkerShutdown::new();

        let result = run_notification_workers(
            database,
            "failing-worker",
            NotificationWorkerOptions {
                concurrency: 3,
                idle_poll_interval: Duration::from_millis(10),
                ..Default::default()
            },
            Arc::new(BTreeMap::new()),
            Arc::new(NoCredentials),
            Arc::new(FailingClock),
            shutdown.clone(),
        );

        assert!(matches!(
            result,
            Err(NotificationWorkerError::ClockUnavailable)
        ));
        assert!(
            shutdown.is_requested(),
            "a worker failure must stop and wake the entire pool"
        );
    }

    struct PanickingClock;

    impl NotificationWorkerClock for PanickingClock {
        fn now_unix_seconds(&self) -> Result<u64, NotificationWorkerError> {
            panic!("injected worker panic");
        }
    }

    #[test]
    fn worker_panic_stops_pool_and_returns_a_stable_error() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("worker-panic.sqlite");
        let shutdown = NotificationWorkerShutdown::new();

        let result = run_notification_workers(
            database,
            "panicking-worker",
            NotificationWorkerOptions {
                concurrency: 2,
                idle_poll_interval: Duration::from_millis(10),
                ..Default::default()
            },
            Arc::new(BTreeMap::new()),
            Arc::new(NoCredentials),
            Arc::new(PanickingClock),
            shutdown.clone(),
        );

        assert!(matches!(
            result,
            Err(NotificationWorkerError::WorkerPanicked)
        ));
        assert!(shutdown.is_requested());
    }

    #[test]
    fn pre_requested_shutdown_prevents_worker_polling() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("already-stopped.sqlite");
        let shutdown = NotificationWorkerShutdown::new();
        shutdown.request_shutdown();
        let clock = Arc::new(CountingClock(std::sync::atomic::AtomicUsize::new(0)));

        let report = run_notification_workers(
            database,
            "stopped-worker",
            NotificationWorkerOptions {
                concurrency: 2,
                ..Default::default()
            },
            Arc::new(BTreeMap::new()),
            Arc::new(NoCredentials),
            clock.clone(),
            shutdown,
        )
        .unwrap();

        assert_eq!(report.workers_started, 2);
        assert_eq!(report.completed_deliveries, 0);
        assert_eq!(report.empty_polls, 0);
        assert_eq!(clock.0.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn shutdown_wakes_and_joins_idle_workers() {
        let directory = tempfile::tempdir().unwrap();
        let database = directory.path().join("workers.sqlite");
        let shutdown = NotificationWorkerShutdown::new();
        let worker_shutdown = shutdown.clone();
        let started = std::time::Instant::now();
        let handle = thread::spawn(move || {
            run_notification_workers(
                database,
                "test-worker",
                NotificationWorkerOptions {
                    concurrency: 2,
                    idle_poll_interval: Duration::from_secs(30),
                    ..Default::default()
                },
                Arc::new(BTreeMap::new()),
                Arc::new(NoCredentials),
                Arc::new(FixedClock),
                worker_shutdown,
            )
        });
        thread::sleep(Duration::from_millis(100));
        shutdown.request_shutdown();
        let report = handle.join().unwrap().unwrap();
        assert_eq!(report.workers_started, 2);
        assert!(started.elapsed() < Duration::from_secs(5));
        assert!(shutdown.is_requested());
    }
}
