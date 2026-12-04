// Разбор того, что наловили. Только логика, без ввода-вывода.
//
// Вся головная боль тут от proxy ARP: роутер или точка доступа отвечает своим
// MAC за всю подсеть (wifi с изоляцией клиентов, офисные сети). Это не спуфинг,
// сеть просто так устроена. Такой MAC показываю отдельно, а если хост ответил
// и сам - показываю хост, и ответ прокси конфликтом не считается.

use std::collections::{HashMap, HashSet};
use std::net::Ipv4Addr;
use std::time::Duration;

use crate::packet::Mac;

// ответ одного MAC за один адрес
#[derive(Debug, Clone, Copy)]
pub struct Answer {
    pub mac: Mac,
    pub rtt: Duration,
    // false, если переспрашивали: на какой запрос ответ - неизвестно,
    // rtt от последнего, то есть занижен
    pub rtt_exact: bool,
    pub mismatch: bool,
}

// clippy хочет enum, но признаки друг от друга не зависят
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone)]
pub struct Host {
    pub ip: Ipv4Addr,
    pub mac: Mac,
    pub rtt: Duration,
    pub rtt_exact: bool,
    pub conflicts: Vec<Mac>,   // другие MAC, которые тоже заявили этот IP
    pub header_mismatch: bool, // src в ethernet != sha в ARP
    pub shared_mac: bool,      // этот же MAC отвечает ещё за пару адресов
    pub proxied: bool,         // за адрес ответил только прокси, реальный MAC не виден
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Proxy {
    pub mac: Mac,
    pub addresses: usize,
    // крайние адреса, за которые он ответил - для вывода
    pub first: Ipv4Addr,
    pub last: Ipv4Addr,
}

pub struct Report {
    pub hosts: Vec<Host>,
    pub proxies: Vec<Proxy>,
    pub sent: u64,
    // ответы раньше нашего запроса, которые хост потом не подтвердил.
    // ответы на запросы самой ОС сюда не попадают - там MAC совпадает
    pub unsolicited: u64,
    // сколько выкинули по лимитам (похоже на флуд)
    pub ignored: u64,
    pub interrupted: bool,
    pub elapsed: Duration,
}

impl Report {
    // что показать человеку: без `all` прокси схлопывается в одну строку
    pub fn visible(&self, all: bool) -> impl Iterator<Item = &Host> {
        let mut seen = HashSet::new();
        self.hosts
            .iter()
            .filter(move |h| all || !h.proxied || seen.insert(h.mac))
    }

    pub fn proxy_for(&self, mac: Mac) -> Option<&Proxy> {
        self.proxies.iter().find(|p| p.mac == mac)
    }

    pub fn suspicious(&self) -> usize {
        self.hosts
            .iter()
            .filter(|h| !h.conflicts.is_empty() || h.header_mismatch)
            .count()
    }
}

pub fn analyze(
    answers: Vec<(Ipv4Addr, Vec<Answer>)>,
    proxy_threshold: usize,
) -> (Vec<Host>, Vec<Proxy>) {
    let mut per_mac: HashMap<Mac, usize> = HashMap::new();
    for (_, list) in &answers {
        for a in list {
            *per_mac.entry(a.mac).or_default() += 1;
        }
    }

    let is_proxy = |m: &Mac| proxy_threshold > 0 && per_mac[m] >= proxy_threshold;
    let mut proxies: Vec<Proxy> = per_mac
        .iter()
        .filter(|(m, _)| is_proxy(m))
        .map(|(&mac, &addresses)| {
            // answers приходят из HashMap в произвольном порядке - берём min/max
            let (first, last) = answers
                .iter()
                .filter(|(_, l)| l.iter().any(|a| a.mac == mac))
                .fold(
                    (Ipv4Addr::BROADCAST, Ipv4Addr::UNSPECIFIED),
                    |(lo, hi), (ip, _)| (lo.min(*ip), hi.max(*ip)),
                );
            Proxy {
                mac,
                addresses,
                first,
                last,
            }
        })
        .collect();
    proxies.sort_by(|a, b| b.addresses.cmp(&a.addresses).then(a.mac.cmp(&b.mac)));

    let mut hosts: Vec<Host> = answers
        .into_iter()
        .map(|(ip, list)| {
            // подделанный заголовок считаю и у ответов прокси: поддельный "прокси" - классика MITM
            let any_mismatch = list.iter().any(|a| a.mismatch);
            let (real, via_proxy): (Vec<Answer>, Vec<Answer>) =
                list.into_iter().partition(|a| !is_proxy(&a.mac));
            let hidden = real.is_empty();
            let mut picked = if hidden { via_proxy } else { real };
            let first = picked.remove(0);
            Host {
                ip,
                mac: first.mac,
                rtt: first.rtt,
                rtt_exact: first.rtt_exact,
                header_mismatch: any_mismatch,
                conflicts: picked.iter().map(|a| a.mac).collect(),
                shared_mac: !hidden && per_mac[&first.mac] > 1,
                proxied: hidden,
            }
        })
        .collect();

    hosts.sort_unstable_by_key(|h| h.ip);
    (hosts, proxies)
}

#[cfg(test)]
mod tests {
    use super::*;

    const GW: Mac = Mac([0x00, 0xab, 0xcd, 0, 0, 1]);

    fn ip(n: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 0, n)
    }

    fn answer(mac: Mac) -> Answer {
        Answer {
            mac,
            rtt: Duration::ZERO,
            rtt_exact: true,
            mismatch: false,
        }
    }

    #[test]
    fn proxy_range_ignores_answer_order() {
        let answers = [7, 9, 1, 10, 3, 2, 4, 5, 6, 8]
            .map(|n| (ip(n), vec![answer(GW)]))
            .to_vec();
        let (_, proxies) = analyze(answers, 8);
        assert_eq!((proxies[0].first, proxies[0].last), (ip(1), ip(10)));
    }

    #[test]
    fn below_threshold_is_a_shared_mac_not_a_proxy() {
        let answers = (1..=3).map(|n| (ip(n), vec![answer(GW)])).collect();
        let (hosts, proxies) = analyze(answers, 8);
        assert!(proxies.is_empty());
        assert!(hosts.iter().all(|h| h.shared_mac && !h.proxied));
    }
}
