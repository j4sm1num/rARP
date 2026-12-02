// Выбор интерфейса для скана.

use std::io::{self, Write};
use std::net::{IpAddr, Ipv4Addr, UdpSocket};

use anyhow::{Result, anyhow, bail};
use ipnetwork::{IpNetwork, Ipv4Network};
use pnet_datalink::NetworkInterface;

use crate::packet::Mac;

// Такой MAC macOS отдаёт вместо настоящего, когда процессу его "не положено" видеть
// (песочница, некоторые контексты без root). Слать кадры с ним нельзя - ответы уйдут в никуда.
const MASKED_MAC: Mac = Mac([0x02, 0, 0, 0, 0, 0]);

// Виртуальные мосты/туннели. Опускаю их вниз списка, когда угадываю интерфейс,
// иначе на машине с VM или docker можно случайно сканировать мост вместо реальной сети.
const VIRTUAL_PREFIXES: &[&str] = &[
    "bridge", "vmenet", "vmnet", "vboxnet", "docker", "br-", "virbr", "veth", "lxc", "lxd", "cni",
    "flannel", "tap", "tun", "utun", "awdl", "llw", "anpi", "ap",
];

pub struct Iface {
    pub name: String,
    pub mac: Mac,
    pub ip: Ipv4Addr,
    pub net: Ipv4Network,
    pub raw: NetworkInterface,
}

pub fn select(name: Option<&str>) -> Result<Iface> {
    let all = pnet_datalink::interfaces();

    if let Some(name) = name {
        let raw = all.into_iter().find(|i| i.name == name).ok_or_else(|| {
            anyhow!("interface '{name}' not found (see `rarp --list-interfaces`)")
        })?;
        return check(raw);
    }

    // connect() на UDP ничего не шлёт, просто спрашивает у ядра маршрут.
    // С full-tunnel VPN тут вернётся адрес туннеля - он отфильтрован ниже, идём дальше.
    let src = default_route_source();
    let mut default_err = None;
    let mut candidates = Vec::new();
    let mut fallback_err = None;
    for raw in all {
        let v4 = ipv4_of(&raw);
        let routed = src.is_some_and(|s| v4.is_some_and(|n| n.ip() == s));
        // обычный физический интерфейс с адресом - его отказ тоже стоит показать
        let plausible = v4.is_some()
            && !is_virtual(&raw.name)
            && !raw.is_loopback()
            && !raw.is_point_to_point();
        match check(raw) {
            Ok(i) if routed => return Ok(i),
            Ok(i) => candidates.push(i),
            // причина отказа для интерфейса с маршрутом - самая полезная подсказка
            Err(e) if routed => default_err = Some(e),
            Err(e) if plausible && fallback_err.is_none() => fallback_err = Some(e),
            Err(_) => {}
        }
    }

    candidates.retain(|c| c.net.prefix() < 31);
    candidates.sort_by_key(|c| (is_virtual(&c.name), !c.raw.is_running()));
    candidates.into_iter().next().ok_or_else(|| {
        default_err.or(fallback_err).unwrap_or_else(|| {
            anyhow!("no usable interface found, pick one with -i (see --list-interfaces)")
        })
    })
}

fn is_virtual(name: &str) -> bool {
    VIRTUAL_PREFIXES.iter().any(|p| name.starts_with(p))
}

fn check(raw: NetworkInterface) -> Result<Iface> {
    let name = raw.name.clone();
    if !raw.is_up() {
        bail!("interface {name} is down");
    }
    if raw.is_loopback() {
        bail!("interface {name} is a loopback");
    }
    if raw.is_point_to_point() {
        bail!("interface {name} is point-to-point, there is no ARP on it");
    }
    #[allow(clippy::cast_sign_loss)]
    if raw.flags & (libc::IFF_NOARP as u32) != 0 {
        bail!("interface {name} has ARP disabled");
    }
    let mac = raw
        .mac
        .map(Mac::from)
        .filter(|m| m.is_valid_host())
        .ok_or_else(|| anyhow!("interface {name} has no Ethernet address"))?;
    if mac == MASKED_MAC {
        bail!("the OS hides the real MAC of {name} from this process (got {mac}), run as root");
    }
    let net = ipv4_of(&raw).ok_or_else(|| anyhow!("interface {name} has no IPv4 address"))?;

    Ok(Iface {
        name,
        mac,
        ip: net.ip(),
        net,
        raw,
    })
}

fn ipv4_of(raw: &NetworkInterface) -> Option<Ipv4Network> {
    raw.ips.iter().find_map(|n| match n {
        IpNetwork::V4(v4) if !v4.ip().is_unspecified() => Some(*v4),
        _ => None,
    })
}

fn default_route_source() -> Option<Ipv4Addr> {
    let sock = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).ok()?;
    // TEST-NET-1, реально никуда не маршрутизируется
    sock.connect((Ipv4Addr::new(192, 0, 2, 1), 9)).ok()?;
    match sock.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_unspecified() => Some(ip),
        IpAddr::V4(_) | IpAddr::V6(_) => None,
    }
}

pub fn print_list() -> io::Result<()> {
    let default = select(None).ok().map(|i| i.name);
    let mut out = io::stdout().lock();

    writeln!(out, "  {:<16} {:<17}  {:<18}  FLAGS", "NAME", "MAC", "IPV4")?;
    for i in pnet_datalink::interfaces() {
        let mark = if default.as_deref() == Some(i.name.as_str()) {
            '*'
        } else {
            ' '
        };
        let mac = i
            .mac
            .map_or_else(|| "-".into(), |m| Mac::from(m).to_string());
        let ip = ipv4_of(&i).map_or_else(|| "-".into(), |n| n.to_string());

        let mut flags = Vec::new();
        if i.is_up() {
            flags.push("up");
        }
        if i.is_running() {
            flags.push("running");
        }
        if i.is_loopback() {
            flags.push("loopback");
        }
        if i.is_point_to_point() {
            flags.push("p2p");
        }

        writeln!(
            out,
            "{mark} {:<16} {mac:<17}  {ip:<18}  {}",
            i.name,
            flags.join(",")
        )?;
    }
    if default.is_some() {
        writeln!(out, "\n* used by default")?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn virtual_names() {
        for n in [
            "bridge100",
            "vmenet0",
            "docker0",
            "br-1a2b",
            "utun3",
            "veth12",
        ] {
            assert!(is_virtual(n), "{n}");
        }
        for n in ["en0", "eth0", "wlan0", "enp3s0", "em0", "igb0", "wlp2s0"] {
            assert!(!is_virtual(n), "{n}");
        }
    }
}
