//! WebSocket-выход для окна в браузере: те же сообщения `IpcMsg`, что и в Unix-сокете.
//! Включается ключом `--web`. Слушает только 127.0.0.1.
//!
//! Трафик видит только тот, кто знает ключ: порт на localhost открыт всем пользователям машины,
//! а WebSocket может открыть любая страница в браузере. Поэтому проверяются и ключ, и `Origin`.

use std::io::{Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use futures_util::{SinkExt, StreamExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{broadcast, mpsc};
use tokio_tungstenite::accept_hdr_async_with_config;
use tokio_tungstenite::tungstenite::handshake::server::{ErrorResponse, Request, Response};
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Bytes, Message};

use crate::counters::Counters;

/// Порт по умолчанию для `--web`.
pub const DEFAULT_PORT: u16 = 9001;
const MAX_CLIENTS: usize = 4;
/// Сколько сообщений ждёт медленную вкладку; дальше они для неё теряются.
const CLIENT_QUEUE: usize = 1024;
const STATS_EVERY: Duration = Duration::from_secs(1);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Очереди подключённых вкладок.
type Clients = Arc<Mutex<Vec<mpsc::Sender<Bytes>>>>;

/// Ключ доступа. Хранится в личном каталоге сессии, чтобы открытая страница пережила
/// перезапуск `net_listener`; без такого каталога ключ каждый раз новый.
pub fn load_token() -> std::io::Result<String> {
    let path = std::env::var_os("XDG_RUNTIME_DIR").map(|dir| std::path::Path::new(&dir).join("netdata-web.token"));
    if let Some(Ok(old)) = path.as_ref().map(std::fs::read_to_string) {
        if old.len() == 32 && old.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Ok(old);
        }
    }
    let mut random = [0u8; 16];
    std::fs::File::open("/dev/urandom")?.read_exact(&mut random)?;
    let token: String = random.iter().map(|b| format!("{b:02x}")).collect();
    if let Some(path) = path {
        write_private(&path, &token)?;
    }
    Ok(token)
}

/// Файл, который читает только владелец.
pub fn write_private(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    let _ = std::fs::remove_file(path);
    std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?.write_all(text.as_bytes())
}

/// Страница принимается только с этой же машины (в том числе через SSH-туннель).
fn origin_allowed(origin: &str) -> bool {
    let Some(rest) = origin.strip_prefix("http://") else {
        return false;
    };
    let (host, port) = rest.split_once(':').unwrap_or((rest, "80"));
    matches!(host, "127.0.0.1" | "localhost") && port.parse::<u16>().is_ok()
}

/// Принимает вкладки и раздаёт им кадры. Завершается, когда закрыт канал от парсеров.
pub async fn run(
    listener: TcpListener,
    token: String,
    mut rx: broadcast::Receiver<mempool::PoolSlot<common::NetData>>,
    counters: Arc<Counters>,
) {
    let clients = Clients::default();
    let token: Arc<str> = token.into();
    let mut stats_tick = tokio::time::interval(STATS_EVERY);
    let mut frame = Vec::with_capacity(common::net_serde::SER_MAX_FRAME_LEN);
    loop {
        tokio::select! {
            got = rx.recv() => match got {
                Ok(slot) => {
                    // Без вкладок кодировать незачем: слот сразу возвращается в пул.
                    if clients.lock().unwrap_or_else(|e| e.into_inner()).is_empty() {
                        continue;
                    }
                    let data = unsafe { &*slot.body };
                    match common::net_serde::encode_packet(&slot.meta, data, &mut frame) {
                        Ok(()) => send_all(&clients, &frame, &counters),
                        Err(e) => tracing::warn!("WEB: encode: {}", e),
                    }
                }
                Err(broadcast::error::RecvError::Lagged(n)) => {
                    counters.ipc_lagged.fetch_add(n, Ordering::Relaxed);
                }
                Err(broadcast::error::RecvError::Closed) => break,
            },
            _ = stats_tick.tick() => {
                if common::net_serde::encode_stats(&counters.snapshot(), &mut frame).is_ok() {
                    send_all(&clients, &frame, &counters);
                }
            }
            accepted = listener.accept() => match accepted {
                Ok((stream, _)) => {
                    tokio::spawn(client(stream, token.clone(), clients.clone(), counters.clone()));
                }
                Err(e) => tracing::warn!("WEB: accept: {}", e),
            },
        }
    }
}

/// Кладёт сообщение в очередь каждой вкладки, никого не дожидаясь.
fn send_all(clients: &Clients, frame: &[u8], counters: &Counters) {
    let bytes = Bytes::copy_from_slice(frame);
    clients.lock().unwrap_or_else(|e| e.into_inner()).retain(|tx| match tx.try_send(bytes.clone()) {
        Ok(()) => true,
        Err(mpsc::error::TrySendError::Full(_)) => {
            counters.ipc_lost.fetch_add(1, Ordering::Relaxed);
            true
        }
        Err(mpsc::error::TrySendError::Closed(_)) => false,
    });
}

/// Одна вкладка: проверка, затем пересылка из очереди до отключения.
async fn client(stream: TcpStream, token: Arc<str>, clients: Clients, counters: Arc<Counters>) {
    let check = move |request: &Request, response: Response| -> Result<Response, ErrorResponse> {
        let origin = request.headers().get("origin").and_then(|v| v.to_str().ok());
        let key = request.uri().query().and_then(|q| q.strip_prefix("token="));
        if origin.is_some_and(origin_allowed) && key == Some(&*token) {
            Ok(response)
        } else {
            tracing::warn!("WEB: rejected connection, origin {origin:?}");
            let mut refusal = ErrorResponse::new(None);
            *refusal.status_mut() = tokio_tungstenite::tungstenite::http::StatusCode::FORBIDDEN;
            Err(refusal)
        }
    };
    // Вкладка ничего не присылает, поэтому большие входящие сообщения не нужны.
    let config = WebSocketConfig::default().max_message_size(Some(4096));
    let handshake = accept_hdr_async_with_config(stream, check, Some(config));
    let Ok(Ok(socket)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, handshake).await else {
        return;
    };

    let (tx, mut queue) = mpsc::channel::<Bytes>(CLIENT_QUEUE);
    // Статистика первой: по `run_id` окно узнаёт о перезапуске раньше, чем увидит новый `seq`.
    let mut first = Vec::new();
    if common::net_serde::encode_stats(&counters.snapshot(), &mut first).is_ok() {
        let _ = tx.try_send(first.into());
    }
    {
        let mut list = clients.lock().unwrap_or_else(|e| e.into_inner());
        list.retain(|c| !c.is_closed());
        if list.len() >= MAX_CLIENTS {
            tracing::warn!("WEB: too many clients");
            return;
        }
        list.push(tx);
    }

    let (mut sink, mut incoming) = socket.split();
    loop {
        tokio::select! {
            out = queue.recv() => {
                let Some(bytes) = out else { break };
                if sink.send(Message::Binary(bytes)).await.is_err() {
                    break;
                }
            }
            got = incoming.next() => match got {
                Some(Ok(Message::Close(_)) | Err(_)) | None => break,
                Some(Ok(_)) => {}
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use common::{CapMeta, IpcMsg};
    use mempool::PoolAcquire;
    use tokio_tungstenite::tungstenite::client::IntoClientRequest;

    /// Принимаются только страницы с localhost по http.
    #[test]
    fn only_local_origins() {
        assert!(origin_allowed("http://127.0.0.1:8080"));
        assert!(origin_allowed("http://localhost"));
        for bad in ["https://example.com", "http://example.com:8080", "http://127.0.0.1.evil.com", "null", ""] {
            assert!(!origin_allowed(bad), "{bad}");
        }
    }

    fn request(port: u16, token: &str, origin: &str) -> Request {
        let mut request = format!("ws://127.0.0.1:{port}/?token={token}").into_client_request().unwrap();
        request.headers_mut().insert("origin", origin.parse().unwrap());
        request
    }

    /// Без ключа и с чужой страницы — отказ. С ключом первой приходит статистика, затем кадр.
    #[tokio::test]
    async fn serves_frames_only_with_the_token() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let pool: &'static mempool::MemPool<common::NetData, 2> = Box::leak(Box::new(mempool::MemPool::new()));
        let (tx, rx) = broadcast::channel(4);
        let server = tokio::spawn(run(listener, "secret".into(), rx, Arc::new(Counters::new())));
        let local = "http://127.0.0.1:8080";

        for bad in [request(port, "wrong", local), request(port, "secret", "http://example.com")] {
            assert!(tokio_tungstenite::connect_async(bad).await.is_err());
        }
        let (mut socket, _) = tokio_tungstenite::connect_async(request(port, "secret", local)).await.unwrap();
        let first = socket.next().await.unwrap().unwrap().into_data();
        assert!(matches!(common::net_serde::decode(&first).unwrap(), IpcMsg::Stats(_)));

        let mut slot = pool.acquire().unwrap();
        slot.meta = CapMeta { seq: 5, ts_us: 6, orig_len: 60 };
        let mac = common::MacAddr6::default();
        let data = common::NetData {
            eth: common::EthData { src: mac, dst: mac, dir: common::EDirection::Unknown, prot: common::EthType::Unsupported },
            payload: common::NetPayload::Err(common::ParseError::Unknown_Error),
        };
        unsafe { std::ptr::write(slot.body, data) };
        assert!(tx.send(slot).is_ok());
        loop {
            let got = socket.next().await.unwrap().unwrap().into_data();
            if let IpcMsg::Packet { meta, .. } = common::net_serde::decode(&got).unwrap() {
                assert_eq!(meta.seq, 5);
                break;
            }
        }
        drop(tx);
        server.await.unwrap();
    }
}
