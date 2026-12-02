// Сам скан.
//
// Отдельный поток шлёт запросы с заданной скоростью, текущий поток читает ответы.
// Общего у них два плоских массива атомиков по индексу цели: "уже ответил"
// (чтобы повторы не слать живым) и "когда последний раз спросили" (для RTT).
// Локов на горячем пути нет.
//
// Цели приходят отсортированными и без повторов (см. targets.rs): индекс по IP -
// бинарный поиск, а не HashMap, иначе на миллионах адресов уходят сотни мегабайт.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use pnet_datalink::{Channel, Config, DataLinkReceiver, DataLinkSender};

use crate::iface::Iface;
use crate::packet::{self, Mac};

// пауза между раундами, чтобы поздние ответы успели прийти до повтора
const ROUND_GAP: Duration = Duration::from_millis(150);
// как часто приёмник просыпается проверить дедлайн и Ctrl-C
const POLL: Duration = Duration::from_millis(50);
const SEND_ATTEMPTS: u32 = 20;
// 0 в sent_at = "ещё не спрашивали"
const NOT_SENT: u64 = 0;

pub struct Settings {
    pub rate: u32,      // запросов в секунду
    pub retries: u8,    // доп. раунды для молчащих
    pub wait: Duration, // сколько слушать после последнего запроса
    // MAC, ответивший за столько адресов и больше, считаю proxy ARP. 0 - выключено.
    pub proxy_threshold: usize,
}

#[derive(Debug, Clone)]
pub struct Host {
    pub ip: Ipv4Addr,
    pub mac: Mac,
    pub rtt: Duration,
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
    // Ответы, пришедшие раньше нашего вопроса, MAC из которых хост потом не подтвердил.
    // Ответы на собственные ARP-запросы ОС сюда не попадают: у них тот же MAC,
    // что хост назвал нам сам.
    pub unsolicited: u64,
    pub interrupted: bool,
    pub elapsed: Duration,
}

impl Report {
    // хосты, которые стоит показать человеку: реальные + по одной строке на прокси
    pub fn visible(&self) -> impl Iterator<Item = &Host> {
        let mut seen = HashSet::new();
        self.hosts
            .iter()
            .filter(move |h| !h.proxied || seen.insert(h.mac))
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

pub struct Scanner {
    tx: Box<dyn DataLinkSender>,
    rx: Box<dyn DataLinkReceiver>,
    mac: Mac,
    ip: Ipv4Addr,
}

impl Scanner {
    // Единственное место, где нужны права.
    pub fn open(iface: &Iface) -> Result<Self> {
        let cfg = Config {
            read_timeout: Some(POLL),
            read_buffer_size: 1 << 16,
            write_buffer_size: 1 << 12,
            // ответы приходят юникастом нам, чужой трафик не нужен
            promiscuous: false,
            ..Config::default()
        };

        let chan = pnet_datalink::channel(&iface.raw, cfg).map_err(|e| {
            // на macOS без root тут ENOENT, а не EACCES, так что смотрю на euid
            // SAFETY: обычный сисколл без аргументов
            let hint = if unsafe { libc::geteuid() } != 0 {
                " (needs root, or cap_net_raw on Linux)"
            } else {
                ""
            };
            anyhow!("cannot open {}: {e}{hint}", iface.name)
        })?;

        match chan {
            Channel::Ethernet(tx, rx) => Ok(Scanner {
                tx,
                rx,
                mac: iface.mac,
                ip: iface.ip,
            }),
            _ => bail!("{} is not an Ethernet interface", iface.name),
        }
    }

    #[cfg(test)]
    fn from_parts(
        tx: Box<dyn DataLinkSender>,
        rx: Box<dyn DataLinkReceiver>,
        mac: Mac,
        ip: Ipv4Addr,
    ) -> Self {
        Scanner { tx, rx, mac, ip }
    }

    // targets обязаны быть отсортированы и без повторов
    pub fn run(self, targets: &[Ipv4Addr], cfg: &Settings, stop: &AtomicBool) -> Result<Report> {
        debug_assert!(targets.windows(2).all(|w| w[0] < w[1]));
        let started = Instant::now();
        let Scanner {
            mut tx,
            mut rx,
            mac,
            ip,
        } = self;
        let n = targets.len();

        let answered: Vec<AtomicBool> = (0..n).map(|_| AtomicBool::new(false)).collect();
        let sent_at: Vec<AtomicU64> = (0..n).map(|_| AtomicU64::new(NOT_SENT)).collect();
        let sender_done = AtomicBool::new(false);
        let abort = AtomicBool::new(false);

        let shared = Shared {
            answered: &answered,
            sent_at: &sent_at,
            epoch: Instant::now(),
        };
        let halted = || stop.load(Ordering::Relaxed) || abort.load(Ordering::Relaxed);

        let (sent, received) = thread::scope(|s| {
            let sender = s.spawn(|| {
                let r = send_all(tx.as_mut(), mac, ip, targets, cfg, &shared, &halted);
                if r.is_err() {
                    // приёмнику незачем дослушивать --wait, скан всё равно провален
                    abort.store(true, Ordering::Relaxed);
                }
                sender_done.store(true, Ordering::Release);
                r
            });

            let mut rcv = Receiver::new(targets, mac, ip, cfg.proxy_threshold, &shared);
            let r = rcv.drain(rx.as_mut(), cfg.wait, &sender_done, &halted);
            if r.is_err() {
                abort.store(true, Ordering::Relaxed);
            }

            let sent = sender.join().map_err(|_| anyhow!("sender thread panicked"));
            (sent, r.map(|interrupted| (interrupted, rcv)))
        });

        // ошибка отправителя важнее: из-за неё приёмник и остановился
        let sent = sent??;
        let (_, rcv) = received?;
        let interrupted = stop.load(Ordering::Relaxed);
        let unsolicited = rcv.unconfirmed_early();
        let (hosts, proxies) = analyze(rcv.into_answers(), cfg.proxy_threshold);
        Ok(Report {
            hosts,
            proxies,
            sent,
            unsolicited,
            interrupted,
            elapsed: started.elapsed(),
        })
    }
}

struct Shared<'a> {
    answered: &'a [AtomicBool],
    sent_at: &'a [AtomicU64],
    epoch: Instant,
}

impl Shared<'_> {
    // никогда не возвращает NOT_SENT
    fn now_ns(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_nanos())
            .unwrap_or(u64::MAX)
            .max(1)
    }
}

fn send_all(
    tx: &mut dyn DataLinkSender,
    mac: Mac,
    ip: Ipv4Addr,
    targets: &[Ipv4Addr],
    cfg: &Settings,
    sh: &Shared<'_>,
    halted: &dyn Fn() -> bool,
) -> Result<u64> {
    let interval = Duration::from_secs(1) / cfg.rate.max(1);
    let mut frame = packet::request(mac, ip);
    let mut next = Instant::now();
    let mut sent = 0u64;

    for round in 0..=cfg.retries {
        if round > 0 && !sleep_unless(ROUND_GAP, halted) {
            break;
        }

        let mut any = false;
        for (i, &dst) in targets.iter().enumerate() {
            if halted() {
                return Ok(sent);
            }
            if sh.answered[i].load(Ordering::Relaxed) {
                continue;
            }
            if !pace(&mut next, interval, halted) {
                return Ok(sent);
            }
            packet::set_target(&mut frame, dst);
            // время ставлю ДО отправки, иначе быстрый ответ увидит старое значение
            sh.sent_at[i].store(sh.now_ns(), Ordering::Release);
            send_frame(tx, &frame)?;
            sent += 1;
            any = true;
        }
        if !any {
            break;
        }
    }
    Ok(sent)
}

// Держу среднюю скорость по абсолютному расписанию: sleep на каждый пакет
// слишком грубый на больших rate, поэтому сплю только когда идём с опережением.
// false = прервали во время ожидания (на -r 1 это целая секунда).
fn pace(next: &mut Instant, interval: Duration, halted: &dyn Fn() -> bool) -> bool {
    let now = Instant::now();
    if *next > now {
        if !sleep_unless(*next - now, halted) {
            return false;
        }
    } else if now - *next > interval * 64 {
        // застряли (буфер, планировщик) - не догоняем пачкой, сбрасываем расписание
        *next = now;
    }
    *next += interval;
    true
}

fn send_frame(tx: &mut dyn DataLinkSender, frame: &[u8]) -> Result<()> {
    let mut backoff = Duration::from_micros(200);
    for _ in 0..SEND_ATTEMPTS {
        match tx.send_to(frame, None) {
            Some(Ok(())) => return Ok(()),
            Some(Err(e)) if is_transient(&e) => {
                thread::sleep(backoff);
                backoff = (backoff * 2).min(Duration::from_millis(50));
            }
            Some(Err(e)) => return Err(e).context("send failed"),
            None => bail!("send failed: frame rejected by the datalink layer"),
        }
    }
    bail!("send buffer stays full, try a lower --rate")
}

// ENOBUFS на macOS при большом rate - норма, просто ждём
fn is_transient(e: &io::Error) -> bool {
    matches!(
        e.kind(),
        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
    ) || matches!(e.raw_os_error(), Some(libc::ENOBUFS | libc::EAGAIN))
}

// спим кусками, чтобы Ctrl-C срабатывал сразу. false = прервали
fn sleep_unless(total: Duration, halted: &dyn Fn() -> bool) -> bool {
    let end = Instant::now() + total;
    loop {
        if halted() {
            return false;
        }
        let now = Instant::now();
        if now >= end {
            return true;
        }
        thread::sleep((end - now).min(Duration::from_millis(20)));
    }
}

#[derive(Debug, Clone, Copy)]
struct Answer {
    mac: Mac,
    rtt: Duration,
    mismatch: bool,
}

struct Receiver<'a> {
    targets: &'a [Ipv4Addr],
    // все разные MAC, ответившие за адрес, в порядке прихода. Только для ответивших
    answers: HashMap<usize, Vec<Answer>>,
    // (цель, MAC) ответов, пришедших до нашего запроса
    early: HashSet<(usize, Mac)>,
    // за какие адреса успел ответить каждый MAC - чтобы ловить прокси прямо во время скана
    by_mac: HashMap<Mac, Vec<usize>>,
    proxy_threshold: usize,
    mac: Mac,
    ip: Ipv4Addr,
    sh: &'a Shared<'a>,
}

impl<'a> Receiver<'a> {
    fn new(
        targets: &'a [Ipv4Addr],
        mac: Mac,
        ip: Ipv4Addr,
        proxy_threshold: usize,
        sh: &'a Shared<'a>,
    ) -> Self {
        Receiver {
            targets,
            answers: HashMap::new(),
            early: HashSet::new(),
            by_mac: HashMap::new(),
            proxy_threshold,
            mac,
            ip,
            sh,
        }
    }

    fn is_proxy(&self, m: Mac) -> bool {
        self.proxy_threshold > 0
            && self
                .by_mac
                .get(&m)
                .is_some_and(|v| v.len() >= self.proxy_threshold)
    }

    fn has_own_answer(&self, i: usize) -> bool {
        self.answers
            .get(&i)
            .is_some_and(|l| l.iter().any(|a| !self.is_proxy(a.mac)))
    }

    // Ранний ответ сам по себе не атака: ОС могла спросить этот адрес для себя,
    // и ответ на её запрос пришёл нам. Подозрителен он, только если на наш запрос
    // этот MAC за этот адрес так и не ответил.
    fn unconfirmed_early(&self) -> u64 {
        let n = self
            .early
            .iter()
            .filter(|(i, m)| {
                !self
                    .answers
                    .get(i)
                    .is_some_and(|l| l.iter().any(|a| a.mac == *m))
            })
            .count();
        u64::try_from(n).unwrap_or(u64::MAX)
    }

    // Читаю до `wait` после того, как отправитель закончил.
    // Раньше не выхожу, даже если ответили все: второй ответ с другим MAC
    // как раз то, что надо поймать.
    fn drain(
        &mut self,
        rx: &mut dyn DataLinkReceiver,
        wait: Duration,
        sender_done: &AtomicBool,
        halted: &dyn Fn() -> bool,
    ) -> Result<bool> {
        let mut deadline: Option<Instant> = None;
        loop {
            if halted() {
                return Ok(true);
            }
            if sender_done.load(Ordering::Acquire) {
                let d = *deadline.get_or_insert_with(|| Instant::now() + wait);
                if Instant::now() >= d {
                    return Ok(false);
                }
            }
            match rx.next() {
                Ok(frame) => self.handle(frame),
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::TimedOut
                            | io::ErrorKind::WouldBlock
                            | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e).context("receive failed"),
            }
        }
    }

    fn handle(&mut self, frame: &[u8]) {
        let Some(r) = packet::parse_reply(frame) else {
            return;
        };

        // только ответы нам и только от тех, кого спрашивали
        if r.target_ip != self.ip || r.sender_mac == self.mac || !r.sender_mac.is_valid_host() {
            return;
        }
        let Ok(i) = self.targets.binary_search(&r.sender_ip) else {
            return;
        };

        let sent = self.sh.sent_at[i].load(Ordering::Acquire);
        if sent == NOT_SENT {
            // ответ раньше вопроса: в таблицу не пускаю, разбираюсь в конце скана
            self.early.insert((i, r.sender_mac));
            return;
        }

        let mismatch = r.eth_src != r.sender_mac;
        let list = self.answers.entry(i).or_default();
        if let Some(a) = list.iter_mut().find(|a| a.mac == r.sender_mac) {
            a.mismatch |= mismatch;
            return;
        }
        list.push(Answer {
            mac: r.sender_mac,
            rtt: Duration::from_nanos(self.sh.now_ns().saturating_sub(sent)),
            mismatch,
        });

        let seen = self.by_mac.entry(r.sender_mac).or_default();
        seen.push(i);
        let just_became_proxy = self.proxy_threshold > 0 && seen.len() == self.proxy_threshold;

        // Ответ прокси - не ответ хоста. Если считать его ответом, повторов не будет,
        // и хост, чей первый ответ потерялся, так и останется невидимым за прокси.
        if just_became_proxy {
            // срабатывает один раз на прокси, копия списка тут не страшна
            for j in self.by_mac[&r.sender_mac].clone() {
                if !self.has_own_answer(j) {
                    self.sh.answered[j].store(false, Ordering::Relaxed);
                }
            }
        } else if !self.is_proxy(r.sender_mac) {
            self.sh.answered[i].store(true, Ordering::Relaxed);
        }
    }

    fn into_answers(self) -> Vec<(Ipv4Addr, Vec<Answer>)> {
        let targets = self.targets;
        self.answers
            .into_iter()
            .map(|(i, a)| (targets[i], a))
            .collect()
    }
}

// Разбор того, что наловили.
//
// Главная засада - proxy ARP: роутер/точка доступа отвечает своим MAC за чужие
// адреса (Wi-Fi с изоляцией клиентов, некоторые корпоративные сети). Тогда
// "один MAC на всю подсеть" - это не спуфинг и не баг, а так устроена сеть.
// Такой MAC выделяю отдельно, а если за адрес ответил ещё и сам хост -
// показываю хост, а ответ прокси конфликтом не считаю.
fn analyze(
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
    use std::sync::mpsc;

    const ME: Mac = Mac([0x02, 0xaa, 0, 0, 0, 1]);
    const MY_IP: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 100);
    const GW: Mac = Mac([0x00, 0xab, 0xcd, 0, 0, 1]);

    fn ip(n: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 0, 0, n)
    }

    fn mac(n: u8) -> Mac {
        Mac([0x00, 0x11, 0x22, 0x33, 0x44, n])
    }

    // Игрушечная сеть: на каждый запрос отвечают все MAC из таблицы для этого IP.
    struct FakeTx {
        net: HashMap<Ipv4Addr, Vec<Mac>>,
        wire: mpsc::Sender<Vec<u8>>,
    }

    impl DataLinkSender for FakeTx {
        fn build_and_send(
            &mut self,
            _: usize,
            _: usize,
            _: &mut dyn FnMut(&mut [u8]),
        ) -> Option<io::Result<()>> {
            unimplemented!()
        }

        fn send_to(
            &mut self,
            frame: &[u8],
            _: Option<pnet_datalink::NetworkInterface>,
        ) -> Option<io::Result<()>> {
            let dst = packet::target_of(frame).expect("only requests are sent");
            for &m in self.net.get(&dst).into_iter().flatten() {
                let r = packet::reply(m, m, dst, ME, MY_IP);
                self.wire.send(r.to_vec()).ok();
            }
            Some(Ok(()))
        }
    }

    struct FakeRx {
        wire: mpsc::Receiver<Vec<u8>>,
        buf: Vec<u8>,
    }

    impl DataLinkReceiver for FakeRx {
        fn next(&mut self) -> io::Result<&[u8]> {
            match self.wire.recv_timeout(Duration::from_millis(5)) {
                Ok(f) => {
                    self.buf = f;
                    Ok(&self.buf)
                }
                Err(_) => Err(io::ErrorKind::TimedOut.into()),
            }
        }
    }

    fn scan(net: &[(u8, &[Mac])], targets: &[Ipv4Addr], early: &[Vec<u8>]) -> Report {
        let (wtx, wrx) = mpsc::channel();
        for f in early {
            wtx.send(f.clone()).unwrap();
        }
        let tx = FakeTx {
            net: net.iter().map(|(n, m)| (ip(*n), m.to_vec())).collect(),
            wire: wtx,
        };
        let rx = FakeRx {
            wire: wrx,
            buf: Vec::new(),
        };
        let cfg = Settings {
            rate: 100_000,
            retries: 1,
            wait: Duration::from_millis(50),
            proxy_threshold: 8,
        };
        Scanner::from_parts(Box::new(tx), Box::new(rx), ME, MY_IP)
            .run(targets, &cfg, &AtomicBool::new(false))
            .unwrap()
    }

    fn range(a: u8, b: u8) -> Vec<Ipv4Addr> {
        (a..=b).map(ip).collect()
    }

    #[test]
    fn plain_network() {
        let r = scan(
            &[(1, &[mac(1)]), (5, &[mac(5)]), (9, &[mac(9)])],
            &range(1, 20),
            &[],
        );
        let got: Vec<(Ipv4Addr, Mac)> = r.hosts.iter().map(|h| (h.ip, h.mac)).collect();
        assert_eq!(got, vec![(ip(1), mac(1)), (ip(5), mac(5)), (ip(9), mac(9))]);
        assert!(r.proxies.is_empty());
        assert_eq!(r.suspicious(), 0);
        assert!(r.hosts.iter().all(|h| !h.shared_mac && !h.proxied));
        // повторов живым не шлём: 20 в первом раунде + 17 молчащих во втором
        assert_eq!(r.sent, 37);
    }

    #[test]
    fn proxy_arp_is_not_spoofing() {
        // шлюз отвечает за всё, а .5 и .7 ещё и сами
        let (five, seven) = ([GW, mac(5)], [mac(7), GW]);
        let mut net: Vec<(u8, &[Mac])> = (1..=20).map(|n| (n, &[GW][..])).collect();
        net[4] = (5, &five);
        net[6] = (7, &seven);

        let r = scan(&net, &range(1, 20), &[]);
        assert_eq!(
            r.proxies,
            vec![Proxy {
                mac: GW,
                addresses: 20,
                first: ip(1),
                last: ip(20),
            }]
        );
        // за 18 адресов ответил только прокси - им ушёл повтор
        assert_eq!(r.sent, 20 + 18);
        assert_eq!(r.suspicious(), 0);

        let h5 = r.hosts.iter().find(|h| h.ip == ip(5)).unwrap();
        assert_eq!((h5.mac, h5.proxied, h5.conflicts.len()), (mac(5), false, 0));
        let h7 = r.hosts.iter().find(|h| h.ip == ip(7)).unwrap();
        assert_eq!((h7.mac, h7.proxied), (mac(7), false));

        assert_eq!(r.hosts.iter().filter(|h| h.proxied).count(), 18);
        // в таблице: .5, .7 и одна строка за прокси
        assert_eq!(r.visible().count(), 3);
    }

    #[test]
    fn proxy_range_ignores_answer_order() {
        let a = Answer {
            mac: GW,
            rtt: Duration::ZERO,
            mismatch: false,
        };
        let answers = [7, 9, 1, 10, 3, 2, 4, 5, 6, 8]
            .map(|n| (ip(n), vec![a]))
            .to_vec();
        let (_, proxies) = analyze(answers, 8);
        assert_eq!((proxies[0].first, proxies[0].last), (ip(1), ip(10)));
    }

    #[test]
    fn early_reply_confirmed_by_host_is_not_suspicious() {
        // ОС сама спросила .3 до нас: ответ пришёл раньше нашего запроса, но MAC тот же
        let os_traffic = packet::reply(mac(3), mac(3), ip(3), ME, MY_IP).to_vec();
        let r = scan(&[(3, &[mac(3)])], &range(1, 5), &[os_traffic]);
        assert_eq!(r.unsolicited, 0);
        assert_eq!(r.hosts.len(), 1);
    }

    #[test]
    fn early_reply_with_other_mac_is_suspicious() {
        let evil = Mac([0xde, 0xad, 0xbe, 0xef, 0, 1]);
        let fake = packet::reply(evil, evil, ip(3), ME, MY_IP).to_vec();
        let r = scan(&[(3, &[mac(3)])], &range(1, 5), &[fake.clone(), fake]);
        assert_eq!(r.unsolicited, 1);
        assert_eq!(r.hosts[0].mac, mac(3));
    }

    struct BrokenTx;

    impl DataLinkSender for BrokenTx {
        fn build_and_send(
            &mut self,
            _: usize,
            _: usize,
            _: &mut dyn FnMut(&mut [u8]),
        ) -> Option<io::Result<()>> {
            unimplemented!()
        }

        fn send_to(
            &mut self,
            _: &[u8],
            _: Option<pnet_datalink::NetworkInterface>,
        ) -> Option<io::Result<()>> {
            Some(Err(io::ErrorKind::PermissionDenied.into()))
        }
    }

    #[test]
    fn send_error_stops_receiver_early() {
        let (_wtx, wrx) = mpsc::channel();
        let rx = FakeRx {
            wire: wrx,
            buf: Vec::new(),
        };
        let cfg = Settings {
            rate: 1000,
            retries: 0,
            wait: Duration::from_secs(30),
            proxy_threshold: 8,
        };
        let started = Instant::now();
        let r = Scanner::from_parts(Box::new(BrokenTx), Box::new(rx), ME, MY_IP).run(
            &range(1, 5),
            &cfg,
            &AtomicBool::new(false),
        );
        assert!(r.is_err());
        assert!(started.elapsed() < Duration::from_secs(2));
    }

    #[test]
    fn pace_wakes_up_on_stop() {
        let mut next = Instant::now() + Duration::from_secs(10);
        let started = Instant::now();
        assert!(!pace(&mut next, Duration::from_secs(1), &|| true));
        assert!(started.elapsed() < Duration::from_millis(100));
    }

    #[test]
    fn real_conflict_and_shared_mac() {
        let evil = Mac([0xde, 0xad, 0xbe, 0xef, 0, 1]);
        let r = scan(
            &[(1, &[mac(1), evil]), (2, &[mac(2)]), (3, &[mac(2)])],
            &range(1, 5),
            &[],
        );
        let h1 = &r.hosts[0];
        assert_eq!(h1.mac, mac(1));
        assert_eq!(h1.conflicts, vec![evil]);
        assert!(r.hosts[1].shared_mac && r.hosts[2].shared_mac);
        assert_eq!(r.suspicious(), 1);
    }

    #[test]
    fn unsolicited_replies_are_dropped() {
        let fake = packet::reply(mac(9), mac(9), ip(4), ME, MY_IP).to_vec();
        let r = scan(&[(1, &[mac(1)])], &range(1, 5), &[fake]);
        assert_eq!(r.unsolicited, 1);
        assert_eq!(r.hosts.len(), 1);
    }

    #[test]
    fn ignores_foreign_and_own_frames() {
        let other_target = packet::reply(mac(3), mac(3), ip(3), mac(50), ip(50)).to_vec();
        let own = packet::reply(ME, ME, ip(2), ME, MY_IP).to_vec();
        // кадры лежат в канале ещё до отправки, но фильтруются раньше проверки unsolicited
        let r = scan(&[], &range(1, 5), &[other_target, own]);
        assert!(r.hosts.is_empty());
        assert_eq!(r.unsolicited, 0);
    }
}
