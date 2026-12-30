// The net_listener directly accesses the network card, so it needs privileges:
// You can run it with sudo, or assign sudo setcap 'cap_net_raw,cap_net_admin=eip'
// For debugging, it is easiest to use a debug server: sudo lldb-server platform --listen "*:1234" --server
// and connect to it as done in the launch.json file

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio;
use flume;
use anyhow::Result;
mod capture;
mod classify;
mod console;
mod counters;
mod device;
mod ipc_sender;
mod parser;
mod web;


#[allow(dead_code)]
mod statistic;
use tracing_subscriber;

//use statistic::run_stats_aggregator;

const POOL_COUNT: usize = 1024;

static SOCKET_PATH: &str = "/tmpu/net_listener_stats2.sock";

/// Собирает конвейер «захват → парсеры → консоль и IPC» и ждёт Ctrl+C или конца захвата.
/// `--web` или `--web=ПОРТ` включают выход для браузера.
fn web_port(args: impl Iterator<Item = String>) -> Result<Option<u16>> {
    let mut port = None;
    for arg in args {
        port = match arg.split_once('=') {
            None if arg == "--web" => Some(web::DEFAULT_PORT),
            Some(("--web", value)) => Some(value.parse()?),
            _ => anyhow::bail!("unknown argument {arg}; usage: net_listener [--web[=PORT]]"),
        };
    }
    Ok(port)
}

/// Адрес страницы содержит ключ, поэтому в общий лог он не пишется.
fn announce(url: &str) {
    println!("Web page: {url}");
    if let Some(dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        let path = std::path::Path::new(&dir).join("netdata-web.url");
        match web::write_private(&path, &format!("{url}\n")) {
            Ok(()) => println!("Also saved to {}", path.display()),
            Err(e) => println!("Failed to save the address: {e}"),
        }
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let log_file = match std::fs::File::create("/tmpu/net_listener.log") {
        Ok(file) => file,
        Err(e) => {
            println!("Failed to create /tmpu/net_listener.log: {e}");
            return Err(e.into());
        }
    };
    if let Err(e) = tracing_subscriber::fmt()
        .with_writer(log_file)
        .with_ansi(false)
        .try_init()
    {
        println!("Failed to init tracing subscriber: {e}");
        return Err(anyhow::anyhow!(e));
    }

    let web_port = web_port(std::env::args().skip(1))?;

    // 1. Выбираем сетевое устройство.
    let net_device = match device::select_network_device() {
        Ok(Some(device)) => device,
        Ok(None) => return Ok(()),
        Err(e) => {
            println!("Failed to select network device: {e:?}");
            return Err(e);
        }
    };

    let own_mac = parser::get_mac_address(&net_device.name).unwrap_or_default();
    let cores = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let num_parsers = if cores < 4 { 1 } else { cores / 3 };
    println!("Logical cores: {cores}; parser tasks: {num_parsers}");

    let shutdown_flag: Arc<_> = Arc::new(AtomicBool::new(false));
    let counters = Arc::new(counters::Counters::new());
    let cap_pool = mempool::MemPool::<common::NetData, POOL_COUNT>::new();
    let pool: &'static mempool::MemPool<common::NetData, POOL_COUNT> = unsafe { &*(&cap_pool as *const _) };

    //create pipes capture->parser->client
    let (capture_2_parser_sender, capture_2_parser_receiver) =
        // Канал вмещает весь пул: ограничивают только слоты, иначе бронь для управляющих не работает.
        flume::bounded::<mempool::PoolSlot<common::NetData>>(POOL_COUNT);
    let (parser_2_client_sender, parser_2_client_receiver) =
        tokio::sync::broadcast::channel::<mempool::PoolSlot<common::NetData>>(POOL_COUNT);

    let mut client_handles: Vec<std::thread::JoinHandle<()>> = Vec::with_capacity(2usize);
    client_handles.push(std::thread::spawn({
        let shutdown_flag = shutdown_flag.clone();
        || console::run(parser_2_client_receiver, shutdown_flag)
    }));
    client_handles.push(std::thread::spawn({
        let shutdown_flag = shutdown_flag.clone();
        let rx = parser_2_client_sender.subscribe();
        let counters = counters.clone();
        || ipc_sender::run(SOCKET_PATH, rx, shutdown_flag, counters)
    }));


    // Порт занимается и ключ пишется до старта консоли, чтобы ошибка и адрес были видны.
    if let Some(port) = web_port {
        let listener = tokio::net::TcpListener::bind(("127.0.0.1", port)).await?;
        let token = web::load_token()?;
        announce(&format!("http://127.0.0.1:8080/#port={port}&token={token}"));
        tokio::spawn(web::run(listener, token, parser_2_client_sender.subscribe(), counters.clone()));
    }

    let mut parsers_handles: Vec<tokio::task::JoinHandle<()>> = Vec::with_capacity(num_parsers); 
    for _ in 0..num_parsers {
        let rx = capture_2_parser_receiver.clone();
        let tx = parser_2_client_sender.clone();
        let shutdown_flag = shutdown_flag.clone();
        parsers_handles.push(tokio::spawn(
            parser::run(own_mac, rx, tx, shutdown_flag, counters.clone())
        ));   
    }

    {   let shutdown_flag_clone = shutdown_flag.clone();
        // oneshot-канал для оповещения, что capture-поток завершён — требуется,
        // чтобы корректно дождаться завершения цикла захвата и не перепутать его с обычным флагом остановки.
        // shutdown_flag сигнализирует о необходимости выйти (Ctrl+C), но не гарантирует, что поток уже завершился —
        // capture_done_rx ждёт именно завершения capture::run (и используется в select).
        let (capture_done_tx, capture_done_rx) = tokio::sync::oneshot::channel();
        // Отдельный поток: next_packet блокируется до таймаута pcap и не занимает worker Tokio.
        // JoinHandle не кладётся в select — проигравшая ветка отменяется, поток нет.
        let mut capture_thread = Some(std::thread::spawn(move || {
            capture::run(
                net_device,
                capture_2_parser_sender,
                shutdown_flag_clone,
                pool,
                counters,
            );
            let _ = capture_done_tx.send(());
        }));
        tokio::select! {
            _ = capture_done_rx => {
                println!("Capture loop finished");
            }
            _ = tokio::signal::ctrl_c() => {
                println!("Ctrl+C received, shutting down...");
                shutdown_flag.store(true, Ordering::SeqCst);
                println!("Waiting for capture loop to finish...");
                if let Some(handle) = capture_thread.take() {
                    let _ = handle.join();
                }
                println!("Capture loop finished");
            }
        }
    }
    shutdown_flag.store(true, Ordering::SeqCst);

    println!("Waiting for tasks to finish...");
    // parsers_handles содержит JoinHandle<()>, создаваемый с помощью tokio::spawn, для них необходимо await внутри async-функции.
    for handle in parsers_handles {
        let _ = handle.await;
    }
    // client_handles — это обычные OS-потоки с std::thread::spawn и здесь нужен .join(), потому что потоки "выходят" только через join.
    for handle in client_handles {
        let _ = handle.join();
    }

    Ok(()) 
}
