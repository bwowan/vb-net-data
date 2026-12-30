//! Запуск в браузере. Адрес страницы: `http://127.0.0.1:8080/#port=9001&token=КЛЮЧ` —
//! его печатает `net_listener --web`. Всё после `#` браузер никуда не отправляет.

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex};

use eframe::wasm_bindgen::JsCast as _;
use net_visualizator::app::App;
use net_visualizator::source::WsSource;
use net_visualizator::store::Store;

/// Порт `net_listener --web`, если в адресе не назван другой.
const DEFAULT_PORT: &str = "9001";

pub fn run() {
    // В браузере нет потока, который можно занять: запуск асинхронный.
    wasm_bindgen_futures::spawn_local(async {
        if let Err(e) = start().await {
            web_sys::window()
                .and_then(|w| w.document())
                .and_then(|d| d.body())
                .map(|body| body.set_text_content(Some(&format!("net_visualizator: {e}"))));
        }
    });
}

async fn start() -> Result<(), String> {
    let window = web_sys::window().ok_or("no window")?;
    let canvas = window
        .document()
        .and_then(|d| d.get_element_by_id("netdata"))
        .ok_or("no canvas #netdata")?
        .dyn_into::<web_sys::HtmlCanvasElement>()
        .map_err(|_| "#netdata is not a canvas")?;

    let hash = window.location().hash().map_err(|_| "no address")?;
    let param = |name: &str| {
        hash.trim_start_matches('#').split('&').find_map(|pair| pair.strip_prefix(name)?.strip_prefix('='))
    };
    let token = param("token").ok_or("open the address printed by `net_listener --web`")?;
    let port = param("port").unwrap_or(DEFAULT_PORT);
    let server = format!("ws://127.0.0.1:{port}");
    let source = WsSource::new(format!("{server}/?token={token}"));

    let app = App::new(
        Arc::new(Mutex::new(Store::new())),
        Arc::new(AtomicBool::new(false)),
        Arc::new(AtomicBool::new(false)),
        server,
    )
    .with_feed(Box::new(source));
    eframe::WebRunner::new()
        .start(canvas, eframe::WebOptions::default(), Box::new(move |_cc| Ok(Box::new(app))))
        .await
        .map_err(|e| format!("{e:?}"))
}
