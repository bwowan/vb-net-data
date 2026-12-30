//! Окно: полоса вкладок, два уровня фильтров, таблицы пакетов и соединений.
//! eframe 0.37 рисует через [`eframe::App::ui`], не через `update`.
//!
//! # Как читать этот код, если egui в новинку
//!
//! egui — это GUI «немедленного режима» (immediate mode). Объектов «кнопка» или «таблица»,
//! которые создают один раз и потом обновляют, здесь нет. Каждый кадр экрана функция заново
//! проходит по коду и рисует всё, что видит. Отсюда три правила:
//!
//! 1. **Состояние храним сами** (`App`, `Tab`, `Filter`): активную вкладку, текст поиска,
//!    раскрытую строку. egui помнит только мелочи вроде прокрутки и ширины колонок.
//! 2. **Реакция на клик — это проверка на месте**: `if ui.button("..").clicked() { .. }`.
//!    Колбэков «на потом» нет.
//! 3. **`ui` — это «курсор» в области окна.** Каждый виджет занимает место и сдвигает курсор
//!    (по умолчанию вниз). Замыкание `|ui| { .. }` получает `ui` вложенной области.

use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use egui_extras::{Column, TableBuilder};

use crate::filter::{self, Filter};
use crate::graph::{self, GraphView};
use crate::row::Row;
use crate::source::{DataSource, LinkState};
use crate::store::{self, ConnKey, ConnProto, ConnRec, Stats, Store, Tot};
use crate::tally::{AddrTally, Tally};

/// Высота обычной строки таблицы.
const ROW_H: f32 = 18.0;
/// Кадры приходили недавно.
const LIVE: egui::Color32 = egui::Color32::from_rgb(80, 200, 120);
/// Линк есть, но давно молчит, или включена пауза.
const STALE: egui::Color32 = egui::Color32::from_rgb(220, 180, 60);
/// Hello уходит, кадров ещё не было.
const WAIT: egui::Color32 = egui::Color32::from_rgb(150, 150, 150);

/// Тип вкладки: что показывает таблица — кадры или агрегированные соединения.
#[derive(Clone, Copy, PartialEq, Eq)]
enum TabKind {
    Data,        // Кольцо кадров данных (`Store::data`).
    Control,     // Кольцо управляющих кадров (`Store::control`).
    Connections, // Таблица соединений (`Store::conns`).
    Mac,         // Счётчики по MAC (`Store::tally`).
    Ip,          // Счётчики по IP.
    Arp,         // Соответствия IP ↔ MAC из ARP.
    Protocols,   // Счётчики по протоколам.
    Network,     // Схема «кто с кем» (`graph.rs`).
}

impl TabKind {
    /// Подпись на кнопке вкладки в полосе табов.
    fn label(self) -> &'static str {
        match self {
            TabKind::Data        => "Data",
            TabKind::Control     => "Control",
            TabKind::Connections => "Connections",
            TabKind::Mac         => "MAC",
            TabKind::Ip          => "IP",
            TabKind::Arp         => "ARP",
            TabKind::Protocols   => "Protocols",
            TabKind::Network     => "Network",
        }
    }
}

/// Одна вкладка и всё, что она помнит между кадрами.
struct Tab {
    /// Стабильный id для egui (`id_salt`), не индекс в `tabs`.
    id: u64,
    title: String,
    kind: TabKind,
    /// Локальный фильтр этой вкладки; вместе с глобальным — AND.
    filter: Filter,
    /// Раскрытая строка пакетов: `seq` кадра, не индекс в кольце.
    expanded: Option<u64>,
    /// Следовать за хвостом таблицы; снимается при ручной прокрутке вверх.
    autoscroll: bool,
    /// Смещение скролла в прошлом кадре — чтобы заметить прокрутку вверх.
    last_offset: Option<f32>,
    /// Переключатели вкладки «Network».
    graph: GraphView,
    renaming: bool,
    /// Один кадр: после «Rename» поставить фокус в поле.
    focus_rename: bool,
}

impl Tab {
    fn new(id: u64, title: impl Into<String>, kind: TabKind) -> Self {
        Self {
            id,
            title: title.into(),
            kind,
            filter: Filter::default(),
            expanded: None,
            autoscroll: true,
            last_offset: None,
            graph: GraphView::default(),
            renaming: false,
            focus_rename: false,
        }
    }
}

/// Корневое окно: Store общий с потоком приёма, пауза и shutdown — атомики.
pub struct App {
    store: Arc<Mutex<Store>>,
    paused: Arc<AtomicBool>,
    /// При закрытии окна поток приёма выходит на следующем `poll`.
    shutdown: Arc<AtomicBool>,
    /// Путь сокета listener — только для строки статуса.
    listener: String,
    global: Filter,
    tabs: Vec<Tab>,
    active: usize,
    next_id: u64,
    /// Запуск listener, к которому относятся `Tab::expanded`.
    run_id: Option<u64>,
    /// Источник, который опрашивается при отрисовке. `None` в окне: там кадры кладёт свой поток.
    feed: Option<Box<dyn DataSource>>,
}

impl App {
    /// Стартовый набор: вкладки Data, Control, Connections, MAC, IP, ARP, Protocols и Network.
    pub fn new(
        store: Arc<Mutex<Store>>,
        paused: Arc<AtomicBool>,
        shutdown: Arc<AtomicBool>,
        listener: String,
    ) -> Self {
        Self {
            store,
            paused,
            shutdown,
            listener,
            global: Filter::default(),
            tabs: vec![
                Tab::new(1, "Data", TabKind::Data),
                Tab::new(2, "Control", TabKind::Control),
                Tab::new(3, "Connections", TabKind::Connections),
                Tab::new(4, "MAC", TabKind::Mac),
                Tab::new(5, "IP", TabKind::Ip),
                Tab::new(6, "ARP", TabKind::Arp),
                Tab::new(7, "Protocols", TabKind::Protocols),
                Tab::new(8, "Network", TabKind::Network),
            ],
            active: 0,
            next_id: 9,
            run_id: None,
            feed: None,
        }
    }
}

impl App {
    /// Для браузера, где отдельного потока приёма нет.
    pub fn with_feed(mut self, feed: Box<dyn DataSource>) -> Self {
        self.feed = Some(feed);
        self
    }

    /// Забирает накопившееся у источника и кладёт в `Store`.
    fn pump_feed(&mut self) {
        let Some(feed) = &mut self.feed else {
            return;
        };
        let mut batch = Vec::new();
        feed.poll(&mut batch);
        let keep = !self.paused.load(Ordering::Relaxed);
        let mut store = self.store.lock().unwrap_or_else(|err| err.into_inner());
        for msg in batch {
            store.apply(msg, keep);
        }
        store.tick();
        store.evict_conns();
        store.set_link(feed.state());
        store.set_decode_errors(feed.decode_errors());
    }
}

impl eframe::App for App {
    // `eframe` вызывает этот метод на каждый кадр экрана. Это вход всего интерфейса.
    fn ui(&mut self, ui: &mut egui::Ui, _frame: &mut eframe::Frame) {
        // Без мыши тоже обновляться: иначе новые пакеты появятся только при движении.
        // egui перерисовывает окно только по событиям (мышь, клавиатура). `ctx()` — общий контекст
        // приложения; здесь просим у него следующий кадр не позже чем через 100 мс.
        ui.ctx()
            .request_repaint_after(std::time::Duration::from_millis(100));
        // `Store` общий с потоком приёма, поэтому берём мьютекс на время отрисовки кадра.
        // Клон `Arc` нужен, чтобы замок не держал заимствованным весь `self`.
        self.pump_feed();
        let store = Arc::clone(&self.store);
        let store = store.lock().unwrap_or_else(|err| err.into_inner());
        // После перезапуска listener те же `seq` достанутся другим кадрам.
        let run_id = store.listener.map(|stats| stats.run_id);
        if self.run_id != run_id {
            self.run_id = run_id;
            self.tabs.iter_mut().for_each(|tab| tab.expanded = None);
        }
        draw(
            ui,
            &self.listener,
            &self.paused,
            &mut self.global,
            &mut self.tabs,
            &mut self.active,
            &mut self.next_id,
            &store,
        );
    }

    /// Окно закрывается: просим поток приёма выйти.
    fn on_exit(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
    }
}

/// Верх — линк и глобальный фильтр, низ — счётчики, центр — вкладки.
fn draw(
    ui      : &mut egui::Ui,
    listener: &str,          // Путь сокета listener — только для строки статуса.
    paused  : &AtomicBool,   // Состояние паузы.
    global  : &mut Filter,   // Сворачиваемый глобальный фильтр.
    tabs    : &mut Vec<Tab>, // Полоса вкладок.
    active  : &mut usize,    // Индекс активной вкладки.
    next_id : &mut u64,      // Счётчик id для новых вкладок.    
    store   : &Store,        // Общий Store. 
) {
    // Порядок важен: сначала панели у краёв, они забирают себе место, а `CentralPanel`
    // получает всё оставшееся. Строка "top" / "bottom" — идентификатор панели.
    egui::Panel::top("top").show(ui, |ui| top_bar(ui, store, listener, paused, global));
    egui::Panel::bottom("bottom").show(ui, |ui| bottom_bar(ui, store));
    egui::CentralPanel::default().show(ui, |ui| {
        tab_bar(ui, tabs, active, next_id);
        if tabs.is_empty() {
            ui.label("No tabs. Press + to add one.");
            return;
        }
        if *active >= tabs.len() {
            *active = 0;
        }
        let tab_id = tabs[*active].id;
        // Счётчики не хранят кадры, поэтому из фильтра к ним применим только поиск по тексту.
        if matches!(tabs[*active].kind, TabKind::Mac | TabKind::Ip | TabKind::Arp | TabKind::Protocols) {
            ui.horizontal(|ui| {
                ui.label("Search");
                ui.text_edit_singleline(&mut tabs[*active].filter.text);
            });
        } else if tabs[*active].kind != TabKind::Network {
            // Сворачиваемый блок. Открыт он или нет, egui помнит по id. `id_salt` делает id разным
            // у каждой вкладки, иначе раскрытие было бы общим на все.
            egui::CollapsingHeader::new("Filter")
                .id_salt(("local", tab_id))
                .default_open(false)
                .show(ui, |ui| tabs[*active].filter.ui(ui));
        }
        match tabs[*active].kind {
            TabKind::Data => packets(ui, global, &mut tabs[*active], &store.data),
            TabKind::Control => packets(ui, global, &mut tabs[*active], &store.control),
            TabKind::Connections => {
                let id = tabs[*active].id;
                connections(ui, global, &tabs[*active].filter, store, id);
            }
            TabKind::Mac => {
                let rows = addr_rows(store.tally.macs.iter().map(|(mac, t)| (common::MacAddr6(*mac).to_string(), *t)));
                tally_table(ui, &[&global.text, &tabs[*active].filter.text], tab_id, &ADDR_HEADERS, 1, None, rows);
            }
            TabKind::Ip => {
                let rows = addr_rows(store.tally.ips.iter().map(|(ip, t)| (ip.to_string(), *t)));
                tally_table(ui, &[&global.text, &tabs[*active].filter.text], tab_id, &ADDR_HEADERS, 1, None, rows);
            }
            TabKind::Arp => {
                let rows = arp_rows(&store.tally);
                let conflicts = store.tally.arps.values().filter(|t| t.previous.is_some()).count();
                if conflicts > 0 {
                    ui.colored_label(STALE, format!("IP with more than one MAC: {conflicts}"));
                }
                // Ищем по IP и по обоим MAC: первые три колонки.
                tally_table(ui, &[&global.text, &tabs[*active].filter.text], tab_id, &ARP_HEADERS, 3, Some(ARP_PREVIOUS), rows);
            }
            TabKind::Network => graph::show(ui, &store.tally, &mut tabs[*active].graph),
            TabKind::Protocols => {
                let rows = protocol_rows(&store.tally);
                tally_table(ui, &[&global.text, &tabs[*active].filter.text], tab_id, &PROTO_HEADERS, 1, None, rows);
            }
        }
    });
}

/// Состояние линка, Pause/Resume и сворачиваемый глобальный фильтр.
fn top_bar(
    ui: &mut egui::Ui,
    store: &Store,
    listener: &str,
    paused: &AtomicBool,
    global: &mut Filter,
) {
    ui.horizontal(|ui| {
        // Внутри `horizontal` виджеты встают в строку, а не друг под другом.
        let (text, color) = link_label(store, listener);
        ui.colored_label(color, text);
        // `button` сразу рисует кнопку и возвращает `Response` — что с ней произошло в этом кадре.
        let on = paused.load(Ordering::Relaxed);
        if ui.button(if on { "Resume" } else { "Pause" }).clicked() {
            paused.store(!on, Ordering::Relaxed);
        }
        if on {
            ui.colored_label(STALE, "paused");
        }
    });
    egui::CollapsingHeader::new("Global filter")
        .default_open(false)
        .show(ui, |ui| global.ui(ui));
}

/// Подпись линка и цвет: waiting / live / stale.
fn link_label(store: &Store, listener: &str) -> (String, egui::Color32) {
    match store.link {
        LinkState::Waiting => (format!("waiting   {listener}"), WAIT),
        LinkState::Connected { last_rx } => {
            let secs = last_rx.elapsed().as_secs_f32();
            let color = if secs < 2.0 { LIVE } else { STALE };
            (format!("live {secs:.1}s   {listener}"), color)
        }
    }
}

/// Итоги за всё время, скорость за последнюю секунду, размер кольца.
fn bottom_bar(ui: &mut egui::Ui, store: &Store) {
    let stats = &store.stats;
    ui.label(format!(
        "Packets {}    Bytes {}    {} pkt/s    {} B/s    Connections {}    Decode errors {}    Rows: data {}, control {}",
        stats.packets,
        stats.bytes,
        stats.last_packets,
        stats.last_bytes,
        store.conns.len(),
        store.decode_errors,
        store.data.len(),
        store.control.len()
    ));
    // `label` — простой текст, `colored_label` — цветной, `RichText` — текст с оформлением
    // (`weak` — приглушённый, `monospace` — моноширинный, `size` — размер).
    if let Some(l) = &store.listener {
        let text = format!(
            "Listener: captured {}    lost: kernel {}, capture {}, IPC lag {}, IPC send {}    parse errors {}",
            l.captured, l.kernel_lost, l.capture_lost, l.ipc_lagged, l.ipc_lost, l.parse_errors
        );
        if l.lost() > 0 {
            ui.colored_label(STALE, text);
        } else {
            ui.label(text);
        }
    }
    let extra = breakdown(stats);
    if !extra.is_empty() {
        ui.label(egui::RichText::new(extra).weak());
    }
}

/// Краткая разбивка по направлению / L4 / IP / EtherType — только ненулевые.
fn breakdown(stats: &Stats) -> String {
    let mut parts = Vec::new();
    push_counts(&mut parts, &store::DIR_NAMES, &stats.dir);
    push_counts(&mut parts, &store::L4_NAMES, &stats.l4);
    push_counts(&mut parts, &store::IP_NAMES, &stats.ip);
    push_counts(&mut parts, &store::ETH_NAMES, &stats.eth);
    parts.join("   ")
}

/// Добавляет «имя число» для ненулевых корзин.
fn push_counts(parts: &mut Vec<String>, names: &[&str], tots: &[Tot]) {
    for (name, tot) in names.iter().zip(tots) {
        if tot.pkts > 0 {
            parts.push(format!("{name} {}", tot.pkts));
        }
    }
}

/// Полоса вкладок: выбор, Rename/Close по правому клику, «+» и Follow.
/// Действия с вкладками копятся и применяются после рисования — нельзя менять `tabs` внутри цикла.
fn tab_bar(ui: &mut egui::Ui, tabs: &mut Vec<Tab>, active: &mut usize, next_id: &mut u64) {
    // Пока идём по `tabs`, менять сам список нельзя (правило заимствования Rust). Поэтому
    // клики только запоминаются здесь, а выполняются после отрисовки.
    let mut add = None;
    let mut close = None;
    let mut start_rename = None;
    ui.horizontal(|ui| {
        for i in 0..tabs.len() {
            if tabs[i].renaming {
                // Поле ввода получает `&mut String` и правит строку прямо в нашем состоянии.
                let resp =
                    ui.add(egui::TextEdit::singleline(&mut tabs[i].title).desired_width(140.0));
                // `Response` позволяет не только спросить о клике, но и управлять виджетом: дать ему
                // фокус или узнать, что фокус ушёл (пользователь закончил ввод).
                if tabs[i].focus_rename {
                    resp.request_focus();
                    tabs[i].focus_rename = false;
                } else if resp.lost_focus() {
                    tabs[i].renaming = false;
                    if tabs[i].title.trim().is_empty() {
                        tabs[i].title = tabs[i].kind.label().to_string();
                    }
                }
            } else {
                // Текст, который можно нажать; первый аргумент — подсвечен ли он как выбранный.
                let resp = ui.selectable_label(*active == i, &tabs[i].title);
                if resp.clicked() {
                    *active = i;
                }
                // Меню по правой кнопке на этом виджете. `ui.close()` закрывает меню.
                resp.context_menu(|ui| {
                    if ui.button("Rename").clicked() {
                        start_rename = Some(i);
                        ui.close();
                    }
                    if ui.button("Close").clicked() {
                        close = Some(i);
                        ui.close();
                    }
                });
            }
        }
        // Кнопка с выпадающим меню. Замыкание рисуется, только пока меню открыто.
        ui.menu_button("+", |ui| {
            use TabKind::*;
            for kind in [Data, Control, Connections, Mac, Ip, Arp, Protocols, Network] {
                if ui.button(kind.label()).clicked() {
                    add = Some(kind);
                    ui.close();
                }
            }
        });
        if tabs
            .get(*active)
            .is_some_and(|tab| matches!(tab.kind, TabKind::Data | TabKind::Control) && !tab.autoscroll)
        {
            if ui.button("Follow").clicked() {
                tabs[*active].autoscroll = true;
                tabs[*active].last_offset = None;
            }
        }
    });
    if let Some(kind) = add {
        add_tab(tabs, active, next_id, kind);
    }
    if let Some(i) = close {
        close_tab(tabs, active, i);
    }
    if let Some(i) = start_rename {
        if let Some(tab) = tabs.get_mut(i) {
            tab.renaming = true;
            tab.focus_rename = true;
        }
    }
}

/// Новая вкладка получает уникальный `id` и становится активной.
fn add_tab(tabs: &mut Vec<Tab>, active: &mut usize, next_id: &mut u64, kind: TabKind) {
    let n = tabs.iter().filter(|tab| tab.kind == kind).count() + 1;
    let title = if n == 1 {
        kind.label().to_string()
    } else {
        format!("{} {n}", kind.label())
    };
    let id = *next_id;
    *next_id += 1;
    tabs.push(Tab::new(id, title, kind));
    *active = tabs.len() - 1;
}

/// Закрытие сдвигает `active`, чтобы он оставался валидным индексом.
fn close_tab(tabs: &mut Vec<Tab>, active: &mut usize, idx: usize) {
    if idx >= tabs.len() {
        return;
    }
    tabs.remove(idx);
    if tabs.is_empty() {
        *active = 0;
    } else if idx < *active {
        *active -= 1;
    } else if *active >= tabs.len() {
        *active = tabs.len() - 1;
    }
}

/// Таблица пакетов одного кольца: фильтр → индексы в кольце → виртуальные строки.
/// Клик раскрывает полный `Display` под строкой; прокрутка вверх гасит autoscroll.
fn packets(ui: &mut egui::Ui, global: &Filter, tab: &mut Tab, ring: &VecDeque<Row>) {
    // Сначала номера строк, прошедших фильтр: копировать сами строки незачем.
    let idx: Vec<usize> = ring
        .iter()
        .enumerate()
        .filter(|(_, row)| filter::visible_row(global, &tab.filter, row))
        .map(|(i, _)| i)
        .collect();
    if ring.is_empty() {
        ui.label("no packets yet");
        return;
    }
    if idx.is_empty() {
        ui.label("no packets match the filter");
        return;
    }
    ui.label(format!("{} shown", idx.len()));

    // Значения копируются из `tab` в локальные переменные: замыкания таблицы ниже не должны
    // держать заимствование `tab`.
    let expanded = tab.expanded;
    let follow = tab.autoscroll;
    let prev_offset = tab.last_offset;
    let tab_id = tab.id;
    let detail = expanded.and_then(|seq| {
        idx.iter()
            .find(|&&i| ring[i].seq == seq)
            .map(|&i| format!("{} bytes on wire\n{}", ring[i].orig_len, ring[i].data))
    });
    // Таблица рисует только видимые строки (виртуализация). Чтобы прокрутка знала полную
    // длину, высоты всех строк надо задать заранее.
    let heights: Vec<f32> = idx
        .iter()
        .map(|&i| row_height(expanded == Some(ring[i].seq), &detail))
        .collect();

    let mut toggle = None;
    // `TableBuilder` из крейта `egui_extras` описывает таблицу цепочкой вызовов:
    //   id_salt         — свой id, чтобы ширины и прокрутка вкладок не смешивались;
    //   striped         — строки через одну с фоном;
    //   resizable       — ширину колонок можно тянуть мышью;
    //   sense(click)    — строки реагируют на клик;
    //   stick_to_bottom — держаться конца списка (режим Follow);
    //   auto_shrink     — FALSE: не сжиматься под содержимое, занять всю область.
    // Колонки: `exact` — фиксированная ширина, `initial` — начальная, `remainder` — всё, что
    // осталось; `clip` обрезает не влезшее, `at_least` — минимальная ширина.
    // Затем `header` рисует шапку, а `body` — строки.
    let output = TableBuilder::new(ui)
        .id_salt(("pk", tab_id))
        .striped(true)
        .resizable(true)
        .sense(egui::Sense::click())
        .stick_to_bottom(follow)
        .auto_shrink(egui::Vec2b::FALSE)
        .column(Column::exact(64.0))
        .column(Column::exact(108.0))
        .column(Column::exact(40.0))
        .column(Column::initial(64.0))
        .column(Column::initial(150.0).clip(true).at_least(80.0))
        .column(Column::initial(150.0).clip(true).at_least(80.0))
        .column(Column::initial(96.0))
        .column(Column::exact(72.0))
        .column(Column::remainder().clip(true).at_least(120.0))
        .header(22.0, |mut header| {
            for title in [
                "#", "Time", "Dir", "L2", "Src", "Dst", "Proto", "Len", "Info",
            ] {
                header.col(|ui| {
                    ui.strong(title);
                });
            }
        })
        .body(|body| {
            // Строки разной высоты. Замыкание вызывается только для видимых; `row.index()` — номер
            // строки. Каждый `row.col` (или наш `cell`) заполняет следующую ячейку по порядку.
            body.heterogeneous_rows(heights.into_iter(), |mut row| {
                let item = &ring[idx[row.index()]];
                let open = expanded == Some(item.seq);
                row.set_selected(open);
                cell(&mut row, &item.seq.to_string());
                cell(&mut row, &item.time);
                cell(&mut row, &item.dir);
                cell(&mut row, &item.l2);
                cell(&mut row, &item.src);
                cell(&mut row, &item.dst);
                cell(&mut row, &item.proto);
                cell(&mut row, &item.len.to_string());
                row.col(|ui| {
                    ui.add(egui::Label::new(&item.info).truncate());
                    if open {
                        if let Some(text) = &detail {
                            ui.add(
                                egui::Label::new(egui::RichText::new(text).monospace().size(12.0))
                                    .wrap(),
                            );
                        }
                    }
                });
                // `response()` всей строки — вызывается после того, как заполнены её ячейки.
                if row.response().clicked() {
                    toggle = Some(item.seq);
                }
            });
        });

    // `output` — итог отрисовки таблицы: где сейчас прокрутка и какого размера содержимое.
    // Если пользователь уехал вверх от конца, выключаем Follow.
    let offset = output.state.clamped_offset().y;
    let max_y = (output.content_size.y - output.inner_rect.height()).max(0.0);
    if follow {
        if let Some(prev) = prev_offset {
            if offset + 8.0 < prev && max_y - offset > 24.0 {
                tab.autoscroll = false;
            }
        }
    }
    tab.last_offset = Some(offset);
    if let Some(seq) = toggle {
        if tab.expanded == Some(seq) {
            tab.expanded = None;
        } else {
            tab.expanded = Some(seq);
            tab.autoscroll = false;
        }
    }
}

/// Раскрытая строка выше: считаем строки текста (~110 символов на линию).
fn row_height(open: bool, detail: &Option<String>) -> f32 {
    if !open {
        return ROW_H;
    }
    let Some(text) = detail else { return ROW_H };
    let lines = text
        .lines()
        .map(|line| line.len().div_ceil(110).max(1))
        .sum::<usize>()
        .max(1);
    ROW_H + 8.0 + lines as f32 * 15.0
}

/// Соединения: свежие сверху, байты в обе стороны отдельно.
fn connections(ui: &mut egui::Ui, global: &Filter, local: &Filter, store: &Store, tab_id: u64) {
    let mut rows: Vec<(&ConnKey, &ConnRec)> = store
        .conns
        .iter()
        .filter(|(key, rec)| filter::visible_conn(global, local, key, rec))
        .collect();
    rows.sort_by(|a, b| b.1.last.cmp(&a.1.last));
    if rows.is_empty() {
        let text = if store.conns.is_empty() {
            "no connections yet"
        } else {
            "no connections match the filter"
        };
        ui.label(text);
        return;
    }
    ui.label(format!("{} shown", rows.len()));
    TableBuilder::new(ui)
        .id_salt(("cn", tab_id))
        .striped(true)
        .resizable(true)
        .auto_shrink(egui::Vec2b::FALSE)
        .column(Column::initial(110.0))
        .column(Column::initial(180.0).clip(true).at_least(80.0))
        .column(Column::remainder().clip(true).at_least(80.0))
        .column(Column::exact(80.0))
        .column(Column::exact(90.0))
        .column(Column::exact(80.0))
        .column(Column::exact(90.0))
        .column(Column::exact(64.0))
        .header(22.0, |mut header| {
            for title in [
                "Proto",
                "A",
                "B",
                "Pkts A→B",
                "Bytes A→B",
                "Pkts B→A",
                "Bytes B→A",
                "Idle",
            ] {
                header.col(|ui| {
                    ui.strong(title);
                });
            }
        })
        .body(|body| {
            // `rows` — все строки одной высоты: проще, чем `heterogeneous_rows`, хватает их числа.
            body.rows(ROW_H, rows.len(), |mut row| {
                let (key, rec) = rows[row.index()];
                let secs = rec.last.elapsed().as_secs();
                let idle = if secs < 60 {
                    format!("{secs}s")
                } else {
                    format!("{}m{}s", secs / 60, secs % 60)
                };
                cell(&mut row, &conn_proto(key, rec));
                cell(&mut row, &format!("{}:{}", key.a, key.pa));
                cell(&mut row, &format!("{}:{}", key.b, key.pb));
                cell(&mut row, &rec.pkts_ab.to_string());
                cell(&mut row, &rec.bytes_ab.to_string());
                cell(&mut row, &rec.pkts_ba.to_string());
                cell(&mut row, &rec.bytes_ba.to_string());
                cell(&mut row, &idle);
            });
        });
}

const ADDR_HEADERS: [&str; 5] = ["Address", "Packets", "Sent", "Received", "Bytes on wire"];
const ARP_HEADERS: [&str; 5] = ["IP", "MAC", "Previous MAC", "Last op", "Packets"];
/// Непустая ячейка в этой колонке — конфликт, строка подсвечивается.
const ARP_PREVIOUS: usize = 2;
const PROTO_HEADERS: [&str; 4] = ["Protocol", "Level", "Packets", "Bytes on wire"];

/// Строки таблицы адресов: больше пакетов — выше, при равенстве по адресу.
fn addr_rows(items: impl Iterator<Item = (String, AddrTally)>) -> Vec<Vec<String>> {
    let mut items: Vec<_> = items.collect();
    items.sort_by(|a, b| b.1.packets().cmp(&a.1.packets()).then_with(|| a.0.cmp(&b.0)));
    items
        .into_iter()
        .map(|(addr, t)| {
            vec![addr, t.packets().to_string(), t.sent.to_string(), t.received.to_string(), t.bytes.to_string()]
        })
        .collect()
}

/// Строки ARP: сначала конфликты, дальше по числу пакетов и по IP.
fn arp_rows(tally: &Tally) -> Vec<Vec<String>> {
    let mut items: Vec<_> = tally.arps.iter().collect();
    items.sort_by_key(|(ip, t)| (t.previous.is_none(), std::cmp::Reverse(t.packets), **ip));
    items
        .into_iter()
        .map(|(ip, t)| {
            let text = |m| common::MacAddr6(m).to_string();
            let mac = t.mac.map_or_else(|| "?".to_string(), text);
            let previous = t.previous.map(text).unwrap_or_default();
            vec![ip.to_string(), mac, previous, t.op.to_string(), t.packets.to_string()]
        })
        .collect()
}

/// Сначала L2, затем L4; внутри уровня — по числу пакетов.
fn protocol_rows(tally: &Tally) -> Vec<Vec<String>> {
    let mut items: Vec<_> = tally.protocols.iter().collect();
    items.sort_by(|a, b| (a.0.0, b.1.packets).cmp(&(b.0.0, a.1.packets)));
    items
        .into_iter()
        .map(|((level, name), t)| {
            vec![name.clone(), format!("{level:?}"), t.packets.to_string(), t.bytes.to_string()]
        })
        .collect()
}

/// Таблица счётчиков. Поиск смотрит на первые `search_cols` колонок, регистр не важен.
fn tally_table(ui: &mut egui::Ui, search: &[&str], tab_id: u64, headers: &[&str], search_cols: usize, warn_col: Option<usize>, mut rows: Vec<Vec<String>>) {
    for needle in search {
        let needle = needle.trim().to_lowercase();
        rows.retain(|row| row.iter().take(search_cols).any(|text| text.to_lowercase().contains(&needle)));
    }
    if rows.is_empty() {
        ui.label("nothing to show");
        return;
    }
    ui.label(format!("{} shown", rows.len()));
    TableBuilder::new(ui)
        .id_salt(("tl", tab_id))
        .striped(true)
        .resizable(true)
        .auto_shrink(egui::Vec2b::FALSE)
        .column(Column::initial(320.0).clip(true).at_least(120.0))
        .columns(Column::initial(110.0), headers.len() - 1)
        .header(22.0, |mut header| {
            for title in headers {
                header.col(|ui| {
                    ui.strong(*title);
                });
            }
        })
        .body(|body| {
            body.rows(ROW_H, rows.len(), |mut row| {
                let cells = &rows[row.index()];
                let warn = warn_col.is_some_and(|col| !cells[col].is_empty());
                for text in cells {
                    if warn {
                        // Цвет задаётся тексту: `RichText` — строка с оформлением.
                        row.col(|ui| {
                            ui.add(egui::Label::new(egui::RichText::new(text).color(STALE).strong()).truncate());
                        });
                    } else {
                        cell(&mut row, text);
                    }
                }
            });
        });
}

/// Подпись протокола в таблице соединений (TCP или UDP/приложение).
fn conn_proto(key: &ConnKey, rec: &ConnRec) -> String {
    match key.proto {
        ConnProto::Tcp => "TCP".to_string(),
        ConnProto::Udp if rec.udp_app == common::UdpApp::Other => "UDP".to_string(),
        ConnProto::Udp => format!("UDP/{}", rec.udp_app),
    }
}

/// Ячейка с обрезкой длинного текста.
// `ui.add` кладёт настроенный виджет. `truncate` обрезает текст многоточием.
fn cell(row: &mut egui_extras::TableRow<'_, '_>, text: &str) {
    row.col(|ui| {
        ui.add(egui::Label::new(text).truncate());
    });
}
