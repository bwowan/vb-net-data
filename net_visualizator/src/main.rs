//! Точка входа. Окно и страница в браузере — один интерфейс (`app`), различается только запуск:
//! `native.rs` открывает окно и читает Unix-сокет, `web.rs` рисует на `<canvas>` и читает WebSocket.

#[cfg(not(target_arch = "wasm32"))]
mod native;
#[cfg(target_arch = "wasm32")]
mod web;

#[cfg(not(target_arch = "wasm32"))]
fn main() -> anyhow::Result<()> {
    native::run()
}

#[cfg(target_arch = "wasm32")]
fn main() {
    web::run();
}
