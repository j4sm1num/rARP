// Разбор целей. Можно мешать и перечислять через запятую:
//   192.168.1.0/24            CIDR (сеть и broadcast выкидываю для /30 и шире)
//   192.168.1.10-192.168.1.50 диапазон включительно
//   192.168.1.10-50           короткий диапазон по последнему октету
//   192.168.1.7               один адрес

use std::net::Ipv4Addr;

use anyhow::{Context, Result, bail};
use ipnetwork::Ipv4Network;

use crate::iface::Iface;

pub struct Targets {
    // по возрастанию, без повторов
    pub addrs: Vec<Ipv4Addr>,
    // подсеть интерфейса, из которой спрашиваем: в неё попадает больше всего целей
    pub net: Ipv4Network,
    // сколько целей вне этой подсети. ответить им может только proxy ARP,
    // так что обычно это опечатка
    pub off_link: usize,
}

pub fn resolve(specs: &[String], iface: &Iface, limit: u32) -> Result<Targets> {
    let ranges = if specs.is_empty() {
        let net = iface.primary();
        if net.prefix() >= 31 {
            bail!(
                "{} has no usable subnet ({net}), pass targets explicitly",
                iface.name
            );
        }
        vec![host_range(net)]
    } else {
        let mut v = Vec::new();
        for spec in specs.iter().flat_map(|s| s.split(',')) {
            let spec = spec.trim();
            if !spec.is_empty() {
                v.push(parse(spec).with_context(|| format!("bad target '{spec}'"))?);
            }
        }
        v
    };

    // размер проверяю до аллокаций: случайный /8 это 16М адресов
    let total: u64 = ranges.iter().map(|&(a, b)| u64::from(b - a) + 1).sum();
    if total > u64::from(limit) {
        bail!("{total} addresses requested, limit is {limit} (raise it with --max-hosts)");
    }

    let net = pick_net(&iface.nets, &ranges);
    // свои адреса, а ещё сеть и broadcast своей подсети не спрашиваем
    let mut skip: Vec<u32> = iface.nets.iter().map(|n| u32::from(n.ip())).collect();
    if net.prefix() <= 30 {
        skip.extend([u32::from(net.network()), u32::from(net.broadcast())]);
    }
    // Сортирую и убираю повторы на голых u32: HashSet на миллионах адресов съедает
    // сотни мегабайт, а сканеру и так нужен отсортированный список (бинарный поиск).
    let mut nums: Vec<u32> = Vec::with_capacity(usize::try_from(total).unwrap_or(0));
    for (start, end) in ranges {
        nums.extend((start..=end).filter(|n| !skip.contains(n)));
    }
    nums.sort_unstable();
    nums.dedup();
    let addrs: Vec<Ipv4Addr> = nums.into_iter().map(Ipv4Addr::from).collect();

    if addrs.is_empty() {
        bail!("nothing to scan");
    }

    let off_link = addrs.iter().filter(|a| !net.contains(**a)).count();
    Ok(Targets {
        addrs,
        net,
        off_link,
    })
}

// Подсеть, в которую попадает больше всего целей. При равенстве - основная,
// она идёт первой.
fn pick_net(nets: &[Ipv4Network], ranges: &[(u32, u32)]) -> Ipv4Network {
    let inside = |net: &Ipv4Network| -> u64 {
        let (lo, hi) = (u32::from(net.network()), u32::from(net.broadcast()));
        ranges
            .iter()
            .map(|&(a, b)| {
                let (a, b) = (a.max(lo), b.min(hi));
                if a <= b { u64::from(b - a) + 1 } else { 0 }
            })
            .sum()
    };
    let mut best = nets[0];
    let mut best_count = inside(&best);
    for net in &nets[1..] {
        let count = inside(net);
        if count > best_count {
            (best, best_count) = (*net, count);
        }
    }
    best
}

fn parse(spec: &str) -> Result<(u32, u32)> {
    if spec.contains('/') {
        let net: Ipv4Network = spec.parse()?;
        return Ok(host_range(net));
    }

    if let Some((a, b)) = spec.split_once('-') {
        let start: Ipv4Addr = a.trim().parse()?;
        let b = b.trim();
        let end: Ipv4Addr = if b.contains('.') {
            b.parse()?
        } else {
            let last: u8 = b.parse().context("range end must be an address or 0-255")?;
            let [x, y, z, _] = start.octets();
            Ipv4Addr::new(x, y, z, last)
        };
        let (s, e) = (u32::from(start), u32::from(end));
        if s > e {
            bail!("range start is above range end");
        }
        return Ok((s, e));
    }

    let ip: Ipv4Addr = spec.parse()?;
    Ok((u32::from(ip), u32::from(ip)))
}

fn host_range(net: Ipv4Network) -> (u32, u32) {
    let first = u32::from(net.network());
    let last = u32::from(net.broadcast());
    if net.prefix() <= 30 {
        (first + 1, last - 1)
    } else {
        (first, last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Mac;

    fn iface(cidr: &str) -> Iface {
        multi(&[cidr])
    }

    fn multi(cidrs: &[&str]) -> Iface {
        Iface {
            name: "test0".into(),
            mac: Mac([2, 0, 0, 0, 0, 1]),
            nets: cidrs.iter().map(|c| c.parse().unwrap()).collect(),
            raw: pnet_datalink::NetworkInterface {
                name: "test0".into(),
                description: String::new(),
                index: 0,
                mac: None,
                ips: vec![],
                flags: 0,
            },
        }
    }

    fn specs(s: &[&str]) -> Vec<String> {
        s.iter().map(ToString::to_string).collect()
    }

    #[test]
    fn default_is_interface_subnet_without_self() {
        let t = resolve(&[], &iface("10.1.2.5/24"), 1 << 16).unwrap();
        assert_eq!(t.addrs.len(), 253);
        assert_eq!(t.addrs[0], Ipv4Addr::new(10, 1, 2, 1));
        assert_eq!(*t.addrs.last().unwrap(), Ipv4Addr::new(10, 1, 2, 254));
        assert!(!t.addrs.contains(&Ipv4Addr::new(10, 1, 2, 5)));
        assert_eq!(t.off_link, 0);
    }

    #[test]
    fn explicit_range_skips_network_and_broadcast() {
        let t = resolve(&specs(&["10.0.0.0-255"]), &iface("10.0.0.1/24"), 300).unwrap();
        assert_eq!(t.addrs.len(), 253);
        assert!(!t.addrs.contains(&Ipv4Addr::new(10, 0, 0, 0)));
        assert!(!t.addrs.contains(&Ipv4Addr::new(10, 0, 0, 255)));
    }

    #[test]
    fn output_is_sorted_regardless_of_input_order() {
        let t = resolve(
            &specs(&["10.0.0.50", "10.0.0.3-5", "10.0.0.20"]),
            &iface("10.0.0.1/24"),
            100,
        )
        .unwrap();
        let want: Vec<Ipv4Addr> = [3, 4, 5, 20, 50]
            .map(|n| Ipv4Addr::new(10, 0, 0, n))
            .to_vec();
        assert_eq!(t.addrs, want);
    }

    #[test]
    fn ranges_and_dedup() {
        let t = resolve(
            &specs(&["10.0.0.10-12,10.0.0.11", "10.0.0.12-10.0.0.13"]),
            &iface("10.0.0.1/24"),
            100,
        )
        .unwrap();
        let want: Vec<Ipv4Addr> = (10..=13).map(|n| Ipv4Addr::new(10, 0, 0, n)).collect();
        assert_eq!(t.addrs, want);
    }

    #[test]
    fn slash_31_and_32_keep_all_addresses() {
        assert_eq!(parse("10.0.0.0/31").unwrap(), (0x0a00_0000, 0x0a00_0001));
        assert_eq!(parse("10.0.0.9/32").unwrap(), (0x0a00_0009, 0x0a00_0009));
    }

    #[test]
    fn counts_off_link() {
        let t = resolve(
            &specs(&["10.0.0.2", "172.16.0.1"]),
            &iface("10.0.0.1/24"),
            10,
        )
        .unwrap();
        assert_eq!(t.off_link, 1);
    }

    #[test]
    fn secondary_address_is_used_for_its_own_subnet() {
        let i = multi(&["10.0.0.1/24", "192.168.5.10/24"]);

        let t = resolve(&specs(&["192.168.5.0/24"]), &i, 300).unwrap();
        assert_eq!(t.net.ip(), Ipv4Addr::new(192, 168, 5, 10));
        assert_eq!(t.off_link, 0);
        assert_eq!(t.addrs.len(), 253, "without .0, .255 and our own .10");

        let default = resolve(&[], &i, 300).unwrap();
        assert_eq!(default.net.ip(), Ipv4Addr::new(10, 0, 0, 1));
    }

    #[test]
    fn rejects_bad_input() {
        let i = iface("10.0.0.1/24");
        assert!(resolve(&specs(&["10.0.0.0/8"]), &i, 1 << 16).is_err());
        assert!(resolve(&specs(&["10.0.0.20-10"]), &i, 100).is_err());
        assert!(resolve(&specs(&["10.0.0.1-300"]), &i, 100).is_err());
        assert!(resolve(&specs(&["banana"]), &i, 100).is_err());
        assert!(resolve(&specs(&["10.0.0.1"]), &i, 100).is_err());
        assert!(resolve(&[], &iface("10.0.0.1/32"), 100).is_err());
    }
}
