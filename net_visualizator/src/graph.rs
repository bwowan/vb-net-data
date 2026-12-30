//! Вкладка «Network»: узлы — кружки, обмен между ними — линии, по одной на направление.
//!
//! Две части: [`build`] выбирает узлы и связи (чистые данные, проверяется тестами),
//! [`show`] раскладывает их по эллипсам и рисует «художником» egui (`Painter`).

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

use common::MacAddr6;

use crate::tally::{LinkTally, Tally, WINDOW_SECS};

/// Сколько узлов рисуется по отдельности; остальные складываются в «others».
const NODE_LIMIT: usize = 40;

/// Конец связи. Порядок вариантов задаёт порядок узлов на круге.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub(crate) enum Node {
    Ip(IpAddr),
    Mac([u8; 6]),
    Others,
}

/// Где узлу место на схеме.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Class {
    Own,      // Эта машина: в центре.
    Local,    // Локальная сеть: внутренний эллипс.
    External, // Всё остальное: внешний эллипс.
    Group,    // Broadcast и multicast: внешний эллипс, подряд.
}

/// Класс узла по адресу: от него зависят место и цвет.
fn class(node: Node, own: &HashSet<Node>) -> Class {
    if own.contains(&node) {
        return Class::Own;
    }
    match node {
        Node::Mac(mac) if mac[0] & 1 == 1 => Class::Group,
        Node::Mac(_) => Class::Local,
        Node::Ip(ip) if ip.is_multicast() => Class::Group,
        Node::Ip(IpAddr::V4(ip)) if ip.is_broadcast() => Class::Group,
        Node::Ip(IpAddr::V4(ip)) if ip.is_private() || ip.is_link_local() => Class::Local,
        // fc00::/7 (свои адреса сети) и fe80::/10 (адреса звена).
        Node::Ip(IpAddr::V6(ip)) if ip.segments()[0] & 0xfe00 == 0xfc00 => Class::Local,
        Node::Ip(IpAddr::V6(ip)) if ip.segments()[0] & 0xffc0 == 0xfe80 => Class::Local,
        _ => Class::External,
    }
}

/// Одиночный адрес вне локальной сети.
pub(crate) fn is_external(ip: IpAddr) -> bool {
    class(Node::Ip(ip), &HashSet::new()) == Class::External
}

/// Что рисовать: узлы с их весом и направленные связи между номерами узлов.
struct View {
    nodes: Vec<(Node, u64)>,
    edges: Vec<(usize, usize, u64)>, // (откуда, куда, пакетов)
}

/// `total` — считать все пакеты, иначе только за последние `WINDOW_SECS` секунд.
fn build(
    links: &HashMap<(Node, Node), LinkTally>,
    own: &HashSet<Node>,
    hub: Option<Node>, // Шлюз: остаётся на схеме, как и своя машина.
    now: u64,
    total: bool,
) -> View {
    let weighted: Vec<(Node, Node, u64)> = links
        .iter()
        .map(|(&(from, to), link)| (from, to, if total { link.packets } else { link.recent(now) }))
        .filter(|&(_, _, n)| n > 0)
        .collect();

    let mut weight: HashMap<Node, u64> = HashMap::new();
    for &(from, to, n) in &weighted {
        *weight.entry(from).or_default() += n;
        *weight.entry(to).or_default() += n;
    }
    // Своя машина и шлюз остаются всегда, дальше самые активные.
    let mut ranked: Vec<(Node, u64)> = weight.into_iter().collect();
    ranked.sort_by_key(|&(node, n)| (!own.contains(&node) && hub != Some(node), std::cmp::Reverse(n), node));
    let kept: HashSet<Node> = ranked.iter().take(NODE_LIMIT).map(|&(node, _)| node).collect();
    let shown = |node: Node| if kept.contains(&node) { node } else { Node::Others };

    let mut edges: BTreeMap<(Node, Node), u64> = BTreeMap::new();
    let mut nodes: BTreeMap<Node, u64> = BTreeMap::new();
    for (from, to, n) in weighted {
        let (from, to) = (shown(from), shown(to));
        if from != to {
            *edges.entry((from, to)).or_default() += n;
            *nodes.entry(from).or_default() += n;
            *nodes.entry(to).or_default() += n;
        }
    }
    let nodes: Vec<(Node, u64)> = nodes.into_iter().collect();
    let index: HashMap<Node, usize> = nodes.iter().enumerate().map(|(i, &(node, _))| (node, i)).collect();
    let edges = edges.into_iter().map(|((from, to), n)| (index[&from], index[&to], n)).collect();
    View { nodes, edges }
}

/// Высота строки подписи узла.
const LABEL_SIZE: f32 = 14.0;
/// Ширина места под один групповой адрес и высота ряда в верхней полосе MAC-схемы.
const GROUP_CELL: egui::Vec2 = egui::vec2(170.0, 56.0);

/// Равномерно раскладывает узлы `ring` по эллипсу.
fn place_ring(pos: &mut [egui::Pos2], ring: &[usize], center: egui::Pos2, radius: egui::Vec2, start: f32) {
    for (k, &i) in ring.iter().enumerate() {
        let angle = std::f32::consts::TAU * k as f32 / ring.len() as f32 + start;
        pos[i] = center + egui::vec2(angle.cos() * radius.x, angle.sin() * radius.y);
    }
}

/// Полуоси эллипса в `rect` с запасом под подписи.
fn radius_in(rect: egui::Rect) -> egui::Vec2 {
    egui::vec2(rect.width() * 0.5 - 90.0, rect.height() * 0.5 - 48.0).max(egui::vec2(40.0, 40.0))
}

/// Схема по IP: эллипсы по классам вокруг своей машины. Порядок на круге — по адресу,
/// поэтому узел не прыгает, пока состав узлов не меняется.
fn layout_rings(view: &View, own: &HashSet<Node>, rect: egui::Rect) -> Vec<egui::Pos2> {
    let mut pos = vec![rect.center(); view.nodes.len()];
    // (какие классы на этом эллипсе, доля радиуса)
    let rings: [(&[Class], f32); 3] = [
        (&[Class::Own], 0.18),
        (&[Class::Local], 0.55),
        (&[Class::External, Class::Group], 1.0),
    ];
    for (classes, share) in rings {
        let mut ring: Vec<usize> = (0..view.nodes.len())
            .filter(|&i| classes.contains(&class(view.nodes[i].0, own)))
            .collect();
        ring.sort_by_key(|&i| (class(view.nodes[i].0, own), view.nodes[i].0));
        // Один свой адрес стоит ровно в центре.
        if classes == [Class::Own] && ring.len() == 1 {
            continue;
        }
        // Небольшой сдвиг угла у каждого эллипса, чтобы подписи не ложились друг на друга.
        place_ring(&mut pos, &ring, rect.center(), radius_in(rect) * share, share);
    }
    pos
}

/// Схема по MAC: групповые адреса рядами в верхней полосе, под ней звезда вокруг `hub`
/// (шлюза, а пока он неизвестен — своей машины). Второе значение — нижняя граница полосы.
fn layout_star(view: &View, own: &HashSet<Node>, hub: Option<Node>, rect: egui::Rect) -> (Vec<egui::Pos2>, f32) {
    let (mut groups, mut rest): (Vec<usize>, Vec<usize>) =
        (0..view.nodes.len()).partition(|&i| class(view.nodes[i].0, own) == Class::Group);
    // По убыванию адреса: broadcast FF:FF:… всегда первый слева.
    groups.sort_by_key(|&i| std::cmp::Reverse(view.nodes[i].0));

    let columns = ((rect.width() / GROUP_CELL.x) as usize).max(1);
    let rows = groups.len().div_ceil(columns);
    let band = rect.top() + rows as f32 * GROUP_CELL.y;
    let below = egui::Rect::from_min_max(egui::pos2(rect.left(), band), rect.max);

    let mut pos = vec![below.center(); view.nodes.len()];
    for (k, &i) in groups.iter().enumerate() {
        let in_row = columns.min(groups.len() - k / columns * columns);
        let x = rect.left() + rect.width() * ((k % columns) as f32 + 0.5) / in_row as f32;
        pos[i] = egui::pos2(x, rect.top() + (k / columns) as f32 * GROUP_CELL.y + 14.0);
    }

    let center = hub
        .filter(|hub| rest.iter().any(|&i| view.nodes[i].0 == *hub))
        .or_else(|| rest.iter().map(|&i| view.nodes[i].0).find(|node| own.contains(node)));
    // Центральный узел остаётся в середине, остальные — по эллипсу, своя машина снизу.
    rest.retain(|&i| Some(view.nodes[i].0) != center);
    rest.sort_by_key(|&i| (class(view.nodes[i].0, own), view.nodes[i].0));
    place_ring(&mut pos, &rest, below.center(), radius_in(below), std::f32::consts::FRAC_PI_2);
    (pos, band)
}

/// Полный адрес узла текстом.
fn name(node: Node) -> String {
    match node {
        Node::Ip(ip) => ip.to_string(),
        Node::Mac(mac) => MacAddr6(mac).to_string(),
        Node::Others => "others".to_string(),
    }
}

/// IP под MAC-адресом, если он известен.
fn second_line(node: Node, tally: &Tally) -> Option<String> {
    match node {
        Node::Mac(mac) => tally.mac_ips.get(&mac).map(|&ip| short_name(Node::Ip(ip))),
        Node::Ip(_) | Node::Others => None,
    }
}

/// Подпись на схеме: длинный IPv6 укорачивается с начала, полный адрес есть в подсказке.
fn short_name(node: Node) -> String {
    let full = name(node);
    match full.char_indices().rev().nth(17) {
        Some((i, _)) if i > 0 => format!("…{}", &full[i..]),
        _ => full,
    }
}

/// Настройки вкладки: у каждой вкладки «Network» свои.
#[derive(Default)]
pub(crate) struct GraphView {
    by_mac: bool, // Узлы — MAC, иначе IP.
    total : bool, // Все пакеты, иначе только за последние секунды.
}

/// Рисует вкладку: переключатели, легенду и саму схему.
pub(crate) fn show(ui: &mut egui::Ui, tally: &Tally, view_opts: &mut GraphView) {
    ui.horizontal(|ui| {
        // `selectable_value` — кнопка-переключатель: клик записывает второй аргумент в первый.
        ui.selectable_value(&mut view_opts.by_mac, false, "IP");
        ui.selectable_value(&mut view_opts.by_mac, true, "MAC");
        ui.separator();
        ui.selectable_value(&mut view_opts.total, false, format!("Intensity ({WINDOW_SECS} s)"));
        ui.selectable_value(&mut view_opts.total, true, "Total packets");
    });
    let links = if view_opts.by_mac { &tally.links_mac } else { &tally.links_ip };
    let hub = if view_opts.by_mac { tally.gateway() } else { None };
    let view = build(links, &tally.own, hub, tally.now_sec(), view_opts.total);
    if view.nodes.is_empty() {
        ui.label("no traffic to show");
        return;
    }

    let own_color = egui::Color32::from_rgb(80, 200, 120);
    let local_color = egui::Color32::from_rgb(90, 150, 230);
    let external_color = egui::Color32::from_rgb(230, 150, 70);
    let group_color = egui::Color32::from_rgb(150, 150, 150);
    let hub_color = egui::Color32::from_rgb(190, 120, 220);
    ui.horizontal(|ui| {
        ui.colored_label(own_color, "● this host / from it");
        ui.colored_label(local_color, "● local / to this host");
        if view_opts.by_mac {
            ui.colored_label(hub_color, "● gateway");
        } else {
            ui.colored_label(external_color, "● external");
        }
        ui.colored_label(group_color, "● broadcast, multicast");
    });

    // Забираем всё оставшееся место и получаем «художника», который рисует в нём что угодно.
    // `Sense::hover` — область замечает мышь, но на клики не реагирует.
    let (response, painter) = ui.allocate_painter(ui.available_size(), egui::Sense::hover());
    let text_color = ui.visuals().text_color();
    let pos = if view_opts.by_mac {
        let (pos, band) = layout_star(&view, &tally.own, hub, response.rect);
        if band > response.rect.top() {
            // Черта отделяет полосу групповых адресов.
            painter.hline(response.rect.x_range(), band, egui::Stroke::new(1.0, text_color.gamma_multiply(0.3)));
        }
        pos
    } else {
        layout_rings(&view, &tally.own, response.rect)
    };

    let node_radius = |i: usize| {
        let node = view.nodes[i].0;
        if tally.own.contains(&node) || hub == Some(node) { 14.0 } else { 9.0 }
    };
    // Узел под мышью: его связи остаются яркими, остальные гаснут.
    let hovered = response
        .hover_pos()
        .and_then(|mouse| (0..pos.len()).find(|&i| pos[i].distance(mouse) <= node_radius(i) + 3.0));

    let heaviest = view.edges.iter().map(|e| e.2).max().unwrap_or(1) as f32;
    for &(from, to, n) in &view.edges {
        let delta = pos[to] - pos[from];
        if delta.length() < 1.0 {
            continue;
        }
        let dir = delta.normalized();
        // Толщина по логарифму: иначе один поток сделает остальные линии волосяными.
        let width = 1.0 + 5.0 * (n as f32).ln_1p() / heaviest.ln_1p();
        // Сдвиг вбок по ходу движения. У встречной линии `dir` обратный,
        // поэтому она сама окажется с другой стороны.
        let side = egui::vec2(-dir.y, dir.x) * (width * 0.5 + 1.5);
        let start = pos[from] + dir * node_radius(from) + side;
        let end = pos[to] - dir * node_radius(to) + side;

        let mut color = if tally.own.contains(&view.nodes[from].0) {
            own_color
        } else if tally.own.contains(&view.nodes[to].0) {
            local_color
        } else {
            group_color
        };
        if hovered.is_some_and(|i| i != from && i != to) {
            color = color.gamma_multiply(0.15);
        }
        painter.line_segment([start, end], egui::Stroke::new(width, color));
        // Стрелка ближе к получателю.
        let tip = start + (end - start) * 0.7;
        let size = 4.0 + width;
        let normal = egui::vec2(-dir.y, dir.x) * size * 0.5;
        painter.add(egui::Shape::convex_polygon(
            vec![tip + dir * size * 0.5, tip - dir * size * 0.5 + normal, tip - dir * size * 0.5 - normal],
            color,
            egui::Stroke::NONE,
        ));
    }

    // Узлы после линий, чтобы лежать поверх них.
    for (i, &(node, _)) in view.nodes.iter().enumerate() {
        let color = match (node, class(node, &tally.own)) {
            (Node::Others, _) | (_, Class::Group) => group_color,
            (_, Class::Own) => own_color,
            (_, Class::Local) => local_color,
            (_, Class::External) => external_color,
        };
        let is_hub = hub == Some(node);
        let color = if is_hub { hub_color } else { color };
        painter.circle_filled(pos[i], node_radius(i), color);
        let first = if is_hub { format!("gateway {}", short_name(node)) } else { short_name(node) };
        // Строки рисуются по отдельности, чтобы каждая стояла по центру под узлом.
        for (line, text) in std::iter::once(first).chain(second_line(node, tally)).enumerate() {
            painter.text(
                pos[i] + egui::vec2(0.0, node_radius(i) + 2.0 + line as f32 * (LABEL_SIZE + 2.0)),
                egui::Align2::CENTER_TOP,
                text,
                egui::FontId::proportional(LABEL_SIZE),
                text_color,
            );
        }
    }

    if let Some(i) = hovered {
        let sent: u64 = view.edges.iter().filter(|e| e.0 == i).map(|e| e.2).sum();
        let received = view.nodes[i].1 - sent;
        response.on_hover_text_at_pointer(format!(
            "{}{}\nsent {sent}\nreceived {received}",
            name(view.nodes[i].0),
            second_line(view.nodes[i].0, tally).map(|ip| format!("\n{ip}")).unwrap_or_default()
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(last: u8) -> Node {
        Node::Ip(IpAddr::from([10, 0, 0, last]))
    }

    fn link(packets: u64, at: u64) -> LinkTally {
        let mut link = LinkTally::default();
        for _ in 0..packets {
            link.add(at);
        }
        link
    }

    /// Направления — разные связи. Старые пакеты видны в общем счёте и не видны в интенсивности.
    #[test]
    fn directions_and_window() {
        let links = HashMap::from([((ip(1), ip(2)), link(3, 0)), ((ip(2), ip(1)), link(1, 100))]);
        let own = HashSet::from([ip(1)]);
        assert_eq!(build(&links, &own, None, 100, true).edges, [(0, 1, 3), (1, 0, 1)]);
        assert_eq!(build(&links, &own, None, 100, false).edges, [(1, 0, 1)]);
    }

    /// В звезде шлюз в центре своей области, групповые адреса — выше черты, broadcast слева.
    #[test]
    fn hub_is_in_the_center() {
        let (me, gw, other) = (Node::Mac([2; 6]), Node::Mac([4; 6]), Node::Mac([6; 6]));
        let (all, cdp) = (Node::Mac([0xFF; 6]), Node::Mac([1, 0, 0x0C, 0xCC, 0xCC, 0xCC]));
        let links = HashMap::from([
            ((me, gw), link(1, 0)),
            ((other, me), link(9, 0)),
            ((me, all), link(1, 0)),
            ((gw, cdp), link(1, 0)),
        ]);
        let own = HashSet::from([me]);
        let view = build(&links, &own, Some(gw), 0, true);
        let rect = egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(800.0, 600.0));
        let (pos, band) = layout_star(&view, &own, Some(gw), rect);
        let at = |node| pos[view.nodes.iter().position(|&(n, _)| n == node).unwrap()];
        let center = egui::pos2(rect.center().x, (band + rect.bottom()) * 0.5);
        assert_eq!(at(gw), center);
        assert!(at(all).y < band && at(cdp).y < band);
        assert!(at(all).x < at(cdp).x);
        assert!(at(me).y > band && at(other).y > band);
    }

    /// Лишние узлы складываются в «others», своя машина остаётся, даже если молчаливее всех.
    #[test]
    fn extra_nodes_are_collapsed() {
        let hub = ip(200);
        let mut links: HashMap<_, _> = (0..60).map(|n| ((hub, ip(n)), link(5, 0))).collect();
        links.insert((ip(100), hub), link(1, 0));
        let view = build(&links, &HashSet::from([ip(100)]), None, 0, true);
        assert_eq!(view.nodes.len(), NODE_LIMIT + 1);
        assert!(view.nodes.iter().any(|&(node, _)| node == ip(100)));
        assert!(view.nodes.iter().any(|&(node, _)| node == Node::Others));
    }
}
