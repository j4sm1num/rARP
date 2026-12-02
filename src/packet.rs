// Ethernet + ARP. Только IPv4 поверх Ethernet, другого в локалке не встречается.
// Кадр фиксированный, поэтому собираю и разбираю руками, без packet-библиотек.
//
//  0      6      12   14                20   22    28    32    38    42
//  | dst  | src  |type| htype ptype hl pl| op | sha | spa | tha | tpa |

use std::fmt;
use std::net::Ipv4Addr;

// длина запроса без паддинга и FCS
pub const FRAME_LEN: usize = 42;

const ETHERTYPE_ARP: [u8; 2] = [0x08, 0x06];
// htype=1 (ethernet), ptype=0x0800 (ipv4), hlen=6, plen=4
const ARP_IPV4_ETHER: [u8; 6] = [0x00, 0x01, 0x08, 0x00, 6, 4];
const OP_REQUEST: [u8; 2] = [0x00, 0x01];
const OP_REPLY: [u8; 2] = [0x00, 0x02];

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub struct Mac(pub [u8; 6]);

impl Mac {
    pub const BROADCAST: Mac = Mac([0xff; 6]);
    pub const ZERO: Mac = Mac([0; 6]);

    pub fn is_multicast(self) -> bool {
        self.0[0] & 0x01 != 0
    }

    // бит U/L: адрес не от вендора (рандомизация MAC на телефонах, VM, контейнеры)
    pub fn is_locally_administered(self) -> bool {
        self.0[0] & 0x02 != 0
    }

    pub fn is_valid_host(self) -> bool {
        self != Mac::ZERO && !self.is_multicast()
    }
}

impl From<pnet_datalink::MacAddr> for Mac {
    fn from(m: pnet_datalink::MacAddr) -> Self {
        Mac(m.octets())
    }
}

impl fmt::Display for Mac {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let m = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            m[0], m[1], m[2], m[3], m[4], m[5]
        )
    }
}

// who-has на broadcast, tpa пустой - его ставит set_target перед отправкой
pub fn request(src_mac: Mac, src_ip: Ipv4Addr) -> [u8; FRAME_LEN] {
    let mut f = [0u8; FRAME_LEN];
    f[0..6].copy_from_slice(&Mac::BROADCAST.0);
    f[6..12].copy_from_slice(&src_mac.0);
    f[12..14].copy_from_slice(&ETHERTYPE_ARP);
    f[14..20].copy_from_slice(&ARP_IPV4_ETHER);
    f[20..22].copy_from_slice(&OP_REQUEST);
    f[22..28].copy_from_slice(&src_mac.0);
    f[28..32].copy_from_slice(&src_ip.octets());
    // tha в запросе нулевой
    f
}

pub fn set_target(frame: &mut [u8; FRAME_LEN], ip: Ipv4Addr) {
    frame[38..42].copy_from_slice(&ip.octets());
}

#[cfg(test)]
pub fn target_of(frame: &[u8]) -> Option<Ipv4Addr> {
    let f: &[u8; FRAME_LEN] = frame.get(..FRAME_LEN)?.try_into().ok()?;
    (f[12..14] == ETHERTYPE_ARP && f[20..22] == OP_REQUEST).then(|| ip_at(f, 38))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Reply {
    pub eth_src: Mac,    // из ethernet-заголовка
    pub sender_mac: Mac, // sha из ARP
    pub sender_ip: Ipv4Addr,
    pub target_ip: Ipv4Addr,
}

// Только нормальные IPv4/Ethernet ARP reply, остальное в мусор.
// Хвост допускаю - короткие кадры добиваются до 60 байт.
pub fn parse_reply(data: &[u8]) -> Option<Reply> {
    let f: &[u8; FRAME_LEN] = data.get(..FRAME_LEN)?.try_into().ok()?;

    if f[12..14] != ETHERTYPE_ARP || f[14..20] != ARP_IPV4_ETHER || f[20..22] != OP_REPLY {
        return None;
    }

    Some(Reply {
        eth_src: mac_at(f, 6),
        sender_mac: mac_at(f, 22),
        sender_ip: ip_at(f, 28),
        target_ip: ip_at(f, 38),
    })
}

fn mac_at(f: &[u8; FRAME_LEN], off: usize) -> Mac {
    let mut m = [0u8; 6];
    m.copy_from_slice(&f[off..off + 6]);
    Mac(m)
}

fn ip_at(f: &[u8; FRAME_LEN], off: usize) -> Ipv4Addr {
    Ipv4Addr::new(f[off], f[off + 1], f[off + 2], f[off + 3])
}

#[cfg(test)]
pub fn reply(eth_src: Mac, sha: Mac, spa: Ipv4Addr, tha: Mac, tpa: Ipv4Addr) -> [u8; FRAME_LEN] {
    let mut f = request(sha, spa);
    f[0..6].copy_from_slice(&tha.0);
    f[6..12].copy_from_slice(&eth_src.0);
    f[20..22].copy_from_slice(&OP_REPLY);
    f[32..38].copy_from_slice(&tha.0);
    f[38..42].copy_from_slice(&tpa.octets());
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    const ME: Mac = Mac([0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    const PEER: Mac = Mac([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);
    const LO: Ipv4Addr = Ipv4Addr::LOCALHOST;

    #[test]
    fn request_layout() {
        let mut f = request(ME, Ipv4Addr::new(10, 0, 0, 1));
        set_target(&mut f, Ipv4Addr::new(10, 0, 0, 42));

        assert_eq!(&f[0..6], &[0xff; 6]);
        assert_eq!(&f[6..12], &ME.0);
        assert_eq!(&f[12..14], &[0x08, 0x06]);
        assert_eq!(&f[14..22], &[0, 1, 8, 0, 6, 4, 0, 1]);
        assert_eq!(&f[22..28], &ME.0);
        assert_eq!(&f[28..32], &[10, 0, 0, 1]);
        assert_eq!(&f[32..38], &[0; 6]);
        assert_eq!(&f[38..42], &[10, 0, 0, 42]);
        assert_eq!(target_of(&f), Some(Ipv4Addr::new(10, 0, 0, 42)));
    }

    #[test]
    fn parses_padded_reply() {
        let spa = Ipv4Addr::new(192, 168, 1, 7);
        let tpa = Ipv4Addr::new(192, 168, 1, 2);
        let mut f = reply(PEER, PEER, spa, ME, tpa).to_vec();
        f.resize(60, 0);

        let r = parse_reply(&f).expect("valid reply");
        assert_eq!(r.sender_mac, PEER);
        assert_eq!(r.eth_src, PEER);
        assert_eq!(r.sender_ip, spa);
        assert_eq!(r.target_ip, tpa);
        assert_eq!(target_of(&f), None);
    }

    #[test]
    fn rejects_requests_and_garbage() {
        let req = request(PEER, Ipv4Addr::new(1, 2, 3, 4));
        assert!(parse_reply(&req).is_none());
        assert!(parse_reply(&[]).is_none());
        assert!(parse_reply(&[0u8; FRAME_LEN - 1]).is_none());

        let mut ipv4 = reply(PEER, PEER, LO, ME, LO);
        ipv4[12..14].copy_from_slice(&[0x08, 0x00]);
        assert!(parse_reply(&ipv4).is_none());

        let mut bad_hlen = reply(PEER, PEER, LO, ME, LO);
        bad_hlen[18] = 8;
        assert!(parse_reply(&bad_hlen).is_none());
    }

    #[test]
    fn mac_flags() {
        assert!(Mac([0x02, 0, 0, 0, 0, 1]).is_locally_administered());
        assert!(!PEER.is_locally_administered());
        assert!(Mac([0x01, 0, 0x5e, 0, 0, 1]).is_multicast());
        assert!(!Mac::ZERO.is_valid_host());
        assert!(!Mac::BROADCAST.is_valid_host());
        assert!(PEER.is_valid_host());
        assert_eq!(PEER.to_string(), "00:11:22:33:44:55");
    }
}
