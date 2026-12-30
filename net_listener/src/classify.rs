//! Быстрая окраска кадра по заголовкам, до разбора: захвату надо знать класс, чтобы решить,
//! брать ли под кадр слот. Читает несколько байт и ничего не проверяет сверх их наличия.

use mempool::SlotClass;

const ETH_LEN: usize = 14;
/// Сколько расширений IPv6 пропускается в поисках L4.
const MAX_IPV6_EXTENSIONS: usize = 4;

/// `Control` — всё, что не IP (ARP, LLDP, CDP и прочее с LLC), ICMP, ICMPv6, IGMP и служебный UDP.
/// Остальное, включая TCP, ESP, фрагменты, VLAN и слишком короткие кадры, — `Data`.
pub fn classify(frame: &[u8]) -> SlotClass {
    let Some(&[hi, lo]) = frame.get(12..ETH_LEN) else {
        return SlotClass::Data;
    };
    match u16::from_be_bytes([hi, lo]) {
        0x0800 => ipv4(&frame[ETH_LEN..]),
        0x86DD => ipv6(&frame[ETH_LEN..]),
        // VLAN: внутри может быть любой трафик, бронь ему не отдаётся.
        0x8100 | 0x88A8 => SlotClass::Data,
        _ => SlotClass::Control,
    }
}

/// `ip` начинается с заголовка IPv4.
fn ipv4(ip: &[u8]) -> SlotClass {
    if ip.len() < 20 {
        return SlotClass::Data;
    }
    // Не первый фрагмент: заголовка L4 в нём нет.
    if u16::from_be_bytes([ip[6], ip[7]]) & 0x1FFF != 0 {
        return SlotClass::Data;
    }
    let header_len = usize::from(ip[0] & 0x0F) * 4;
    match ip[9] {
        1 | 2 => SlotClass::Control, // ICMP, IGMP
        17 if header_len >= 20 => udp(ip.get(header_len..)),
        _ => SlotClass::Data,
    }
}

/// `ip` начинается с заголовка IPv6; расширения пропускаются до L4.
fn ipv6(ip: &[u8]) -> SlotClass {
    if ip.len() < 40 {
        return SlotClass::Data;
    }
    let mut next = ip[6];
    let mut offset = 40;
    for _ in 0..=MAX_IPV6_EXTENSIONS {
        match next {
            58 => return SlotClass::Control, // ICMPv6
            17 => return udp(ip.get(offset..)),
            // Hop-by-Hop (им начинается MLD), Routing, Destination Options, Fragment, AH.
            0 | 43 | 44 | 51 | 60 => {
                let Some(ext) = ip.get(offset..offset + 8) else { break };
                if next == 44 && u16::from_be_bytes([ext[2], ext[3]]) & 0xFFF8 != 0 {
                    break;
                }
                offset += match next {
                    44 => 8,
                    51 => (usize::from(ext[1]) + 2) * 4,
                    _ => (usize::from(ext[1]) + 1) * 8,
                };
                next = ext[0];
            }
            _ => break,
        }
    }
    SlotClass::Data
}

/// Порт с любой стороны, как у ярлыка `UdpApp`.
fn udp(header: Option<&[u8]>) -> SlotClass {
    let Some(&[a, b, c, d]) = header.and_then(|h| h.get(..4)) else {
        return SlotClass::Data;
    };
    if common::is_control_udp(u16::from_be_bytes([a, b]), u16::from_be_bytes([c, d])) {
        SlotClass::Control
    } else {
        SlotClass::Data
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(ether_type: u16, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 12];
        f.extend_from_slice(&ether_type.to_be_bytes());
        f.extend_from_slice(payload);
        f
    }

    fn udp_header(src: u16, dst: u16) -> [u8; 8] {
        let mut h = [0u8; 8];
        h[..2].copy_from_slice(&src.to_be_bytes());
        h[2..4].copy_from_slice(&dst.to_be_bytes());
        h
    }

    fn v4(protocol: u8, l4: &[u8]) -> Vec<u8> {
        let mut ip = vec![0u8; 20];
        ip[0] = 0x45;
        ip[9] = protocol;
        ip.extend_from_slice(l4);
        frame(0x0800, &ip)
    }

    fn v6(next: u8, rest: &[u8]) -> Vec<u8> {
        let mut ip = vec![0u8; 40];
        ip[0] = 0x60;
        ip[6] = next;
        ip.extend_from_slice(rest);
        frame(0x86DD, &ip)
    }

    /// ARP, LLDP, кадр с длиной вместо EtherType (LLC), ICMP, IGMP и ICMPv6 — управляющие.
    #[test]
    fn non_tcp_udp_control() {
        for f in [frame(0x0806, &[0; 28]), frame(0x88CC, &[0; 10]), frame(0x0100, &[0; 10]),
                  v4(1, &[0; 8]), v4(2, &[0; 8]), v6(58, &[0; 8])] {
            assert_eq!(classify(&f), SlotClass::Control);
        }
    }

    /// UDP управляющий по порту с любой стороны, прочий UDP — данные.
    #[test]
    fn udp_is_decided_by_port() {
        assert_eq!(classify(&v4(17, &udp_header(40000, 53))), SlotClass::Control);
        assert_eq!(classify(&v4(17, &udp_header(67, 68))), SlotClass::Control);
        assert_eq!(classify(&v6(17, &udp_header(5353, 5353))), SlotClass::Control);
        assert_eq!(classify(&v4(17, &udp_header(40000, 443))), SlotClass::Data);
    }

    /// TCP (даже на порту 53), ESP, VLAN и обрезки — данные.
    #[test]
    fn bulk_and_broken_are_data() {
        for f in [v4(6, &udp_header(53, 53)), v4(50, &[0; 8]), frame(0x8100, &[0; 40]),
                  v4(17, &[0; 2]), frame(0x0800, &[0x45; 4]), vec![0u8; 5]] {
            assert_eq!(classify(&f), SlotClass::Data);
        }
    }

    /// Расширения IPv6 пропускаются: MLD идёт за Hop-by-Hop. Не первый фрагмент — данные.
    #[test]
    fn ipv6_extensions_and_fragments() {
        let mut hop = vec![58, 0, 0, 0, 0, 0, 0, 0];
        hop.extend_from_slice(&[0; 8]);
        assert_eq!(classify(&v6(0, &hop)), SlotClass::Control);

        let mut first = vec![17, 0, 0, 1, 0, 0, 0, 0];
        first.extend_from_slice(&udp_header(5353, 5353));
        assert_eq!(classify(&v6(44, &first)), SlotClass::Control);
        first[3] = 0x08; // смещение 1
        assert_eq!(classify(&v6(44, &first)), SlotClass::Data);

        let mut v4_tail = v4(17, &udp_header(53, 53));
        v4_tail[ETH_LEN + 7] = 1;
        assert_eq!(classify(&v4_tail), SlotClass::Data);
    }
}
