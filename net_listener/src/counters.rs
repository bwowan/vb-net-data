//! Счётчики потерь. Пишут захват, парсеры и отправка, читает только отправка.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::time::{SystemTime, UNIX_EPOCH};

/// Общие на все потоки счётчики с запуска `net_listener`.
pub struct Counters {
    run_id          : u64,
    pub captured    : AtomicU64,
    pub kernel_lost : AtomicU64,
    pub capture_lost: AtomicU64,
    /// Управляющие из `capture_lost`. Только для лога, в IPC не уходит.
    pub control_lost: AtomicU64,
    pub parse_errors: AtomicU64,
    pub ipc_lagged  : AtomicU64,
    pub ipc_lost    : AtomicU64,
}

impl Counters {
    /// Номер запуска — время старта в наносекундах: у двух запусков подряд он разный.
    pub fn new() -> Self {
        let run_id = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_nanos() as u64);
        Self {
            run_id,
            captured    : AtomicU64::new(0),
            kernel_lost : AtomicU64::new(0),
            capture_lost: AtomicU64::new(0),
            control_lost: AtomicU64::new(0),
            parse_errors: AtomicU64::new(0),
            ipc_lagged  : AtomicU64::new(0),
            ipc_lost    : AtomicU64::new(0),
        }
    }

    /// Копия счётчиков для сообщения статистики.
    pub fn snapshot(&self) -> common::ListenerStats {
        common::ListenerStats {
            run_id      : self.run_id,
            captured    : self.captured.load(Relaxed),
            kernel_lost : self.kernel_lost.load(Relaxed),
            capture_lost: self.capture_lost.load(Relaxed),
            parse_errors: self.parse_errors.load(Relaxed),
            ipc_lagged  : self.ipc_lagged.load(Relaxed),
            ipc_lost    : self.ipc_lost.load(Relaxed),
        }
    }
}
