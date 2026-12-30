//! Отдаёт разобранные кадры в Unix-датаграмму.
//! Сокет биндится здесь. Получатель присылает любую датаграмму,
//! после этого на его адрес уходят пакеты и раз в секунду — статистика.
//! Первой на каждое приветствие идёт статистика: по `run_id` получатель узнаёт о перезапуске
//! раньше, чем увидит `seq`, начатый заново.

use std::io::{ErrorKind, Result as IoResult};
use std::os::unix::net::{SocketAddr, UnixDatagram};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use tokio::sync::broadcast::{self, error::TryRecvError};

use crate::counters::Counters;

const IDLE_SLEEP: Duration = Duration::from_millis(2);
const STATS_EVERY: Duration = Duration::from_secs(1);

/// Свой Unix-сокет; файл удаляется при `Drop`.
struct BoundSocket {
    uds: UnixDatagram,
    path: String,
}

impl BoundSocket {
    /// Удаляет старый файл сокета и биндит новый, без блокировок.
    fn bind(path: &str) -> IoResult<Self> {
        let _ = std::fs::remove_file(path);
        let uds = UnixDatagram::bind(path)?;
        uds.set_nonblocking(true)?;
        Ok(Self { uds, path: path.to_owned() })
    }
}

impl Drop for BoundSocket {
    fn drop(&mut self) {
        let _ = self.uds.shutdown(std::net::Shutdown::Both);
        let _ = std::fs::remove_file(&self.path);
    }
}

/// Цикл отправки: принимает приветствия, раз в секунду шлёт статистику, между ними пакеты.
/// Не блокируется: не влезло в сокет получателя — кадр считается потерянным.
pub fn run(socket_path: &str,
           mut rx: broadcast::Receiver<mempool::PoolSlot<common::NetData>>,
           shutdown: Arc<AtomicBool>,
           counters: Arc<Counters>)
{
    let sock = match BoundSocket::bind(socket_path) {
        Ok(sock) => sock,
        Err(e) => {
            tracing::error!("IPC: failed to bind {}: {}", socket_path, e);
            return;
        }
    };

    let mut peer: Option<SocketAddr> = None;
    let mut frame = Vec::with_capacity(common::net_serde::SER_MAX_FRAME_LEN);
    let mut hello = [0u8; 64];
    // Когда ушла статистика. `None` — текущий получатель её ещё не видел, пакеты ему рано.
    let mut stats_at: Option<Instant> = None;

    while !shutdown.load(Ordering::Relaxed) {
        match sock.uds.recv_from(&mut hello) {
            Ok((_, addr)) => {
                peer = Some(addr);
                stats_at = None;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::Interrupted => {}
            Err(e) => tracing::warn!("IPC: recv_from: {}", e),
        }

        if peer.is_some() && stats_at.is_none_or(|t| t.elapsed() >= STATS_EVERY) {
            match common::net_serde::encode_stats(&counters.snapshot(), &mut frame) {
                // Сокет полон — попробуем на следующем обороте.
                Ok(()) => if send_frame(&sock, &mut peer, &frame) { stats_at = Some(Instant::now()) },
                Err(e) => tracing::warn!("IPC: encode stats: {}", e),
            }
        }

        match rx.try_recv() {
            // Без получателя отправлять некому, это не потеря.
            Ok(_) if peer.is_none() => {}
            Ok(slot) => {
                let data = unsafe { &*slot.body };
                let sent = stats_at.is_some()
                    && match common::net_serde::encode_packet(&slot.meta, data, &mut frame) {
                        Ok(()) => send_frame(&sock, &mut peer, &frame),
                        Err(e) => {
                            tracing::warn!("IPC: encode: {}", e);
                            false
                        }
                    };
                if !sent {
                    counters.ipc_lost.fetch_add(1, Ordering::Relaxed);
                }
            }
            Err(TryRecvError::Empty) => thread::sleep(IDLE_SLEEP),
            Err(TryRecvError::Lagged(n)) => {
                counters.ipc_lagged.fetch_add(n, Ordering::Relaxed);
            }
            Err(TryRecvError::Closed) => break,
        }
    }
}

/// `true` — датаграмма ушла. Исчезнувший получатель забывается.
fn send_frame(sock: &BoundSocket, peer: &mut Option<SocketAddr>, frame: &[u8]) -> bool {
    let Some(addr) = peer.as_ref() else {
        return false;
    };
    match sock.uds.send_to_addr(frame, addr) {
        Ok(_) => return true,
        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
        Err(e) if e.kind() == ErrorKind::ConnectionRefused || e.kind() == ErrorKind::NotFound => {
            *peer = None;
        }
        Err(e) => tracing::warn!("IPC: send_to: {}", e),
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::{CapMeta, IpcMsg};
    use mempool::PoolAcquire;

    fn recv(sock: &UnixDatagram) -> IpcMsg {
        let mut buf = vec![0u8; common::net_serde::SER_MAX_FRAME_LEN];
        let n = sock.recv(&mut buf).expect("datagram from ipc_sender");
        common::net_serde::decode(&buf[..n]).expect("valid frame")
    }

    /// На приветствие первой уходит статистика, затем пакет со своим `CapMeta`.
    /// Повторное приветствие снова начинается со статистики.
    #[test]
    fn stats_come_before_packets() {
        let dir = std::env::temp_dir().join(format!("netlistener-{}-ipc", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let server = dir.join("server.sock").to_str().unwrap().to_owned();
        let client = UnixDatagram::bind(dir.join("client.sock")).unwrap();
        client.set_read_timeout(Some(Duration::from_secs(5))).unwrap();

        let pool: &'static mempool::MemPool<common::NetData, 2> = Box::leak(Box::new(mempool::MemPool::new()));
        let (tx, rx) = broadcast::channel(4);
        let shutdown = Arc::new(AtomicBool::new(false));
        let counters = Arc::new(Counters::new());
        counters.captured.store(42, Ordering::Relaxed);
        let thread = thread::spawn({
            let (server, shutdown, counters) = (server.clone(), shutdown.clone(), counters.clone());
            move || run(&server, rx, shutdown, counters)
        });
        let hello = || {
            for _ in 0..500 {
                if client.send_to(b"hi", &server).is_ok() {
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
            panic!("ipc_sender did not bind");
        };

        hello();
        let IpcMsg::Stats(first) = recv(&client) else { panic!("stats must come first") };
        assert_eq!(first.captured, 42);
        assert_eq!(first.run_id, counters.snapshot().run_id);

        let meta = CapMeta { seq: 9, ts_us: 1_000_001, orig_len: 60 };
        let mut slot = pool.acquire().unwrap();
        slot.meta = meta;
        let mac = common::MacAddr6::default();
        let data = common::NetData {
            eth: common::EthData {
                src: mac, dst: mac, dir: common::EDirection::Unknown, prot: common::EthType::Unsupported,
            },
            payload: common::NetPayload::Err(common::ParseError::Unknown_Error),
        };
        unsafe { std::ptr::write(slot.body, data) };
        assert!(tx.send(slot).is_ok());
        // На медленной машине между ними может вклиниться ежесекундная статистика.
        let got = loop {
            if let IpcMsg::Packet { meta, .. } = recv(&client) {
                break meta;
            }
        };
        assert_eq!(got, meta);

        hello();
        assert!(matches!(recv(&client), IpcMsg::Stats(_)));

        shutdown.store(true, Ordering::Relaxed);
        thread.join().unwrap();
        assert_eq!(counters.snapshot().ipc_lost, 0);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
