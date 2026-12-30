//! Счётчики для вкладок «MAC», «IP», «ARP» и «Protocols». Копятся с запуска окна, пауза их не останавливает.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr};

use common::{ArpData, ArpOp, CapMeta, EDirection, MacAddr6, NetData, NetPayload};

use web_time::Instant;

use crate::graph::{self, Node};
use crate::row;

/// Потолок адресов в каждой таблице; сверх — вытесняется давно молчащий.
pub(crate) const ADDR_CAP: usize = 4096;

/// За сколько секунд считается интенсивность связи.
pub(crate) const WINDOW_SECS: u64 = 10;
/// Потолок связей в каждой карте; сверх — вытесняется давно молчащая.
const LINK_CAP: usize = 4096;
/// Больше своих адресов не запоминается.
const OWN_CAP: usize = 16;

/// Пакеты в одну сторону между двумя узлами.
#[derive(Clone, Copy, Default)]
pub(crate) struct LinkTally {
    pub(crate) packets: u64,
    /// Корзина на секунду: (номер секунды, пакетов). Старая затирается по кругу.
    window: [(u64, u64); WINDOW_SECS as usize],
    last  : u64,
}

impl LinkTally {
    /// Учитывает один пакет на секунде `sec`.
    pub(crate) fn add(&mut self, sec: u64) {
        self.packets += 1;
        let slot = &mut self.window[(sec % WINDOW_SECS) as usize];
        if slot.0 != sec {
            *slot = (sec, 0);
        }
        slot.1 += 1;
        self.last = sec;
    }

    /// Пакетов за последние `WINDOW_SECS` секунд, считая `now`.
    pub(crate) fn recent(&self, now: u64) -> u64 {
        self.window.iter().filter(|(sec, _)| now.saturating_sub(*sec) < WINDOW_SECS).map(|(_, n)| n).sum()
    }
}

/// Добавляет пакет в связь `from → to`.
fn note_link(map: &mut HashMap<(Node, Node), LinkTally>, from: Node, to: Node, sec: u64) {
    let key = (from, to);
    if map.len() >= LINK_CAP && !map.contains_key(&key) {
        if let Some(old) = map.iter().min_by_key(|(_, l)| l.last).map(|(k, _)| *k) {
            map.remove(&old);
        }
    }
    map.entry(key).or_default().add(sec);
}

/// Счётчики одного адреса.
#[derive(Clone, Copy, Default)]
pub(crate) struct AddrTally {
    pub(crate) sent    : u64, // Кадров с этим адресом в источнике.
    pub(crate) received: u64, // Кадров с этим адресом в получателе.
    pub(crate) bytes   : u64, // Байт на проводе в обе стороны.
    last               : u64, // Номер кадра, в котором адрес был в последний раз.
}

impl AddrTally {
    pub(crate) fn packets(&self) -> u64 {
        self.sent + self.received
    }
}

/// Что ARP сообщил про один IPv4-адрес.
#[derive(Clone, Copy)]
pub(crate) struct ArpTally {
    pub(crate) mac    : Option<MacAddr6Key>, // `None` — адрес пока только спрашивали.
    /// Другой MAC, виденный у этого IP до `mac`. `Some` — конфликт: два устройства с одним
    /// адресом, подмена ARP, а также законная смена (DHCP, VRRP). Само не сбрасывается.
    pub(crate) previous: Option<MacAddr6Key>,
    pub(crate) op     : ArpOp,               // Операция в последнем кадре с этим адресом.
    pub(crate) packets: u64,
    last              : u64,
}

/// Уровень строки в таблице протоколов.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(crate) enum Level {
    L2, // Содержимое Ethernet: IPv4, ARP, LLDP…
    L4, // Внутри IP: TCP, UDP/DNS, ICMPv6…
}

/// Счётчики одного протокола.
#[derive(Clone, Copy, Default)]
pub(crate) struct ProtoTally {
    pub(crate) packets: u64,
    pub(crate) bytes  : u64,
}

/// Все счётчики окна: адреса, ARP, протоколы и связи для схемы.
#[derive(Default)]
pub(crate) struct Tally {
    pub(crate) macs     : HashMap<MacAddr6Key, AddrTally>,
    pub(crate) ips      : HashMap<IpAddr, AddrTally>,
    pub(crate) arps     : HashMap<Ipv4Addr, ArpTally>,
    pub(crate) protocols: BTreeMap<(Level, String), ProtoTally>,
    pub(crate) links_ip : HashMap<(Node, Node), LinkTally>,
    pub(crate) links_mac: HashMap<(Node, Node), LinkTally>,
    /// Адреса этой машины: источники исходящих кадров, и MAC, и IP.
    pub(crate) own      : HashSet<Node>,
    /// Какой IP показывать под MAC на схеме. Из ARP и из кадров с локальным источником.
    pub(crate) mac_ips  : HashMap<MacAddr6Key, IpAddr>,
    /// MAC, через которые шёл обмен с внешними адресами, и число таких кадров.
    gateways            : HashMap<MacAddr6Key, u64>,
    started             : Option<Instant>,
    seen                : u64,
}

/// `MacAddr6` не `Hash`, ключом служат его байты.
pub(crate) type MacAddr6Key = [u8; 6];

impl Tally {
    /// Секунды от первого кадра: общие часы для корзин интенсивности.
    pub(crate) fn now_sec(&self) -> u64 {
        self.started.map_or(0, |t| t.elapsed().as_secs())
    }

    /// Запоминает адрес этой машины.
    fn note_own(&mut self, node: Node) {
        if self.own.len() < OWN_CAP {
            self.own.insert(node);
        }
    }

    /// Шлюз — MAC, через который прошло больше всего кадров во внешнюю сеть и из неё.
    pub(crate) fn gateway(&self) -> Option<Node> {
        self.gateways.iter().max_by_key(|&(mac, n)| (*n, *mac)).map(|(mac, _)| Node::Mac(*mac))
    }

    /// Кадр с внешним IP на дальнем конце пришёл от шлюза или уходит на него.
    fn note_gateway(&mut self, data: &NetData, src: IpAddr, dst: IpAddr) {
        let (mac, ip) = match data.eth.dir {
            EDirection::Incoming => (data.eth.src.0, src),
            EDirection::Outgoing => (data.eth.dst.0, dst),
            _ => return,
        };
        if graph::is_external(ip) && (self.gateways.len() < OWN_CAP || self.gateways.contains_key(&mac)) {
            *self.gateways.entry(mac).or_default() += 1;
        }
    }

    /// IPv4 не заменяется на IPv6: под MAC место только для одного адреса, и IPv4 короче.
    /// Внешние адреса не берутся — они за шлюзом и его адресом не являются.
    fn note_mac_ip(&mut self, mac: MacAddr6, ip: IpAddr) {
        if mac == MacAddr6::empty() || mac.0[0] & 1 == 1 || ip.is_unspecified() || ip.is_multicast() || graph::is_external(ip) {
            return;
        }
        if self.mac_ips.len() >= ADDR_CAP && !self.mac_ips.contains_key(&mac.0) {
            return;
        }
        let known = self.mac_ips.entry(mac.0).or_insert(ip);
        if ip.is_ipv4() || known.is_ipv6() {
            *known = ip;
        }
    }

    /// Учитывает один кадр во всех таблицах.
    pub(crate) fn add(&mut self, meta: &CapMeta, data: &NetData) {
        self.started.get_or_insert_with(Instant::now);
        let sec = self.now_sec();
        let outgoing = data.eth.dir == EDirection::Outgoing;
        note_link(&mut self.links_mac, Node::Mac(data.eth.src.0), Node::Mac(data.eth.dst.0), sec);
        if outgoing {
            self.note_own(Node::Mac(data.eth.src.0));
        }
        self.seen += 1;
        let bytes = u64::from(meta.orig_len);
        let mac = |m: MacAddr6| m.0;
        note(&mut self.macs, mac(data.eth.src), bytes, self.seen, true);
        note(&mut self.macs, mac(data.eth.dst), bytes, self.seen, false);
        let l2 = (Level::L2, row::l2_label(data).to_string());
        self.note_proto(l2, bytes);
        if let NetPayload::Arp(arp) = &data.payload {
            self.note_arp(arp);
            self.note_mac_ip(arp.sender_mac, IpAddr::V4(arp.sender_ip));
        }
        if let NetPayload::Ip(ip) = &data.payload {
            self.note_gateway(data, ip.src, ip.dst);
            self.note_mac_ip(data.eth.src, ip.src);
            note_link(&mut self.links_ip, Node::Ip(ip.src), Node::Ip(ip.dst), sec);
            if outgoing {
                self.note_own(Node::Ip(ip.src));
            }
            note(&mut self.ips, ip.src, bytes, self.seen, true);
            note(&mut self.ips, ip.dst, bytes, self.seen, false);
            self.note_proto((Level::L4, row::proto_label(data)), bytes);
        }
    }

    /// MAC отправителя достоверен всегда, MAC цели — только в ответе: в запросе там нули
    /// или что попало, и известный адрес они затирать не должны.
    fn note_arp(&mut self, arp: &ArpData) {
        let target_mac = matches!(arp.op, ArpOp::Reply).then_some(arp.target_mac);
        self.note_arp_end(arp.sender_ip, Some(arp.sender_mac), arp.op);
        // Gratuitous ARP называет один адрес дважды, кадр при этом один.
        if arp.target_ip != arp.sender_ip {
            self.note_arp_end(arp.target_ip, target_mac, arp.op);
        }
    }

    /// Одна сторона ARP-кадра: MAC, операция и смена MAC у того же IP.
    fn note_arp_end(&mut self, ip: Ipv4Addr, mac: Option<MacAddr6>, op: ArpOp) {
        if self.arps.len() >= ADDR_CAP && !self.arps.contains_key(&ip) {
            if let Some(old) = self.arps.iter().min_by_key(|(_, t)| t.last).map(|(k, _)| *k) {
                self.arps.remove(&old);
            }
        }
        let tally = self.arps.entry(ip).or_insert(ArpTally { mac: None, previous: None, op, packets: 0, last: 0 });
        // 0.0.0.0 шлют все, кто ещё проверяет адрес: разные MAC у него — не конфликт.
        if let Some(mac) = mac.filter(|mac| *mac != MacAddr6::empty() && !ip.is_unspecified()) {
            if tally.mac.is_some_and(|old| old != mac.0) {
                tally.previous = tally.mac;
            }
            tally.mac = Some(mac.0);
        }
        tally.op = op;
        tally.packets += 1;
        tally.last = self.seen;
    }

    /// Прибавляет пакет и байты к строке протокола.
    fn note_proto(&mut self, key: (Level, String), bytes: u64) {
        let tot = self.protocols.entry(key).or_default();
        tot.packets += 1;
        tot.bytes += bytes;
    }
}

/// Прибавляет кадр к счётчикам адреса; `is_src` — он отправитель.
fn note<K: Copy + Eq + Hash>(map: &mut HashMap<K, AddrTally>, key: K, bytes: u64, now: u64, is_src: bool) {
    if map.len() >= ADDR_CAP && !map.contains_key(&key) {
        if let Some(old) = map.iter().min_by_key(|(_, t)| t.last).map(|(k, _)| *k) {
            map.remove(&old);
        }
    }
    let tally = map.entry(key).or_default();
    if is_src {
        tally.sent += 1;
    } else {
        tally.received += 1;
    }
    tally.bytes += bytes;
    tally.last = now;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::row::tcp_packet;
    use common::EDirection;

    fn meta(orig_len: u32) -> CapMeta {
        CapMeta { orig_len, ..Default::default() }
    }

    /// Источник и получатель считаются отдельно, байты берутся с провода.
    #[test]
    fn counts_both_ends() {
        let mut tally = Tally::default();
        let there = tcp_packet([10, 0, 0, 1], 10, [10, 0, 0, 2], 80, 20, EDirection::Outgoing);
        let back = tcp_packet([10, 0, 0, 2], 80, [10, 0, 0, 1], 10, 20, EDirection::Incoming);
        tally.add(&meta(100), &there);
        tally.add(&meta(60), &back);
        let host = tally.ips[&"10.0.0.1".parse::<IpAddr>().unwrap()];
        assert_eq!((host.sent, host.received, host.packets(), host.bytes), (1, 1, 2, 160));
        assert_eq!(tally.macs.len(), 2);
        assert_eq!(tally.protocols[&(Level::L4, "TCP".to_string())].packets, 2);
        assert_eq!(tally.protocols[&(Level::L2, "IPv4".to_string())].bytes, 160);
    }

    /// Запрос не даёт MAC цели, ответ даёт; следующий запрос известный MAC не стирает.
    #[test]
    fn arp_learns_mac_from_reply() {
        let asker = MacAddr6([1; 6]);
        let owner = MacAddr6([2; 6]);
        let (a, b) = (Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2));
        let request = ArpData {
            op: ArpOp::Request,
            sender_mac: asker, sender_ip: a, target_mac: MacAddr6::empty(), target_ip: b,
        };
        let reply = ArpData { op: ArpOp::Reply, sender_mac: owner, sender_ip: b, target_mac: asker, target_ip: a, ..request };
        let mut tally = Tally::default();
        tally.note_arp(&request);
        assert_eq!(tally.arps[&b].mac, None);
        tally.note_arp(&reply);
        tally.note_arp(&request);
        assert_eq!(tally.arps[&b].mac, Some(owner.0));
        assert_eq!(tally.arps[&a].mac, Some(asker.0));
        assert_eq!(tally.arps[&b].packets, 3);
        assert_eq!(tally.arps[&b].previous, None);
    }

    /// Второй MAC у того же IP запоминается как конфликт и остаётся после возврата первого.
    /// У 0.0.0.0 конфликтов нет.
    #[test]
    fn arp_conflict_is_remembered() {
        let (first, second) = (MacAddr6([1; 6]), MacAddr6([2; 6]));
        let ip = Ipv4Addr::new(10, 0, 0, 1);
        let mut tally = Tally::default();
        tally.note_arp_end(ip, Some(first), ArpOp::Reply);
        tally.note_arp_end(ip, Some(first), ArpOp::Reply);
        assert_eq!(tally.arps[&ip].previous, None);
        tally.note_arp_end(ip, Some(second), ArpOp::Reply);
        assert_eq!((tally.arps[&ip].mac, tally.arps[&ip].previous), (Some(second.0), Some(first.0)));
        tally.note_arp_end(ip, Some(first), ArpOp::Reply);
        assert_eq!((tally.arps[&ip].mac, tally.arps[&ip].previous), (Some(first.0), Some(second.0)));

        let zero = Ipv4Addr::UNSPECIFIED;
        tally.note_arp_end(zero, Some(first), ArpOp::Request);
        tally.note_arp_end(zero, Some(second), ArpOp::Request);
        assert_eq!((tally.arps[&zero].mac, tally.arps[&zero].previous), (None, None));
    }

    /// Шлюз узнаётся по внешнему адресу на дальнем конце, сосед по сети им не становится.
    #[test]
    fn gateway_is_the_mac_behind_external_ips() {
        let mut tally = Tally::default();
        let mut local = tcp_packet([192, 168, 1, 2], 1, [192, 168, 1, 3], 2, 20, EDirection::Outgoing);
        local.eth.dst = MacAddr6([8; 6]);
        tally.add(&meta(60), &local);
        assert_eq!(tally.gateway(), None);
        let mut out = tcp_packet([192, 168, 1, 2], 1, [1, 1, 1, 1], 443, 20, EDirection::Outgoing);
        out.eth.dst = MacAddr6([4; 6]);
        let mut back = tcp_packet([1, 1, 1, 1], 443, [192, 168, 1, 2], 1, 20, EDirection::Incoming);
        back.eth.src = MacAddr6([4; 6]);
        tally.add(&meta(60), &out);
        tally.add(&meta(60), &back);
        assert_eq!(tally.gateway(), Some(Node::Mac([4; 6])));
    }

    /// Под MAC остаётся локальный IPv4: внешний адрес и IPv6 его не вытесняют.
    #[test]
    fn mac_keeps_local_ipv4() {
        let mac = MacAddr6([2; 6]);
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        let mut tally = Tally::default();
        tally.note_mac_ip(mac, ip("8.8.8.8"));
        assert!(tally.mac_ips.is_empty());
        tally.note_mac_ip(mac, ip("fe80::1"));
        tally.note_mac_ip(mac, ip("192.168.1.5"));
        tally.note_mac_ip(mac, ip("fe80::1"));
        tally.note_mac_ip(mac, ip("1.1.1.1"));
        assert_eq!(tally.mac_ips[&mac.0], ip("192.168.1.5"));
    }

    /// Сверх потолка уходит адрес, молчащий дольше всех.
    #[test]
    fn cap_evicts_the_stalest() {
        let mut map = HashMap::new();
        for n in 0..ADDR_CAP as u64 + 1 {
            note(&mut map, n, 1, n, true);
        }
        assert_eq!(map.len(), ADDR_CAP);
        assert!(!map.contains_key(&0));
    }
}
