// Сам скан: один поток шлёт запросы, текущий читает ответы. Общее у них -
// атомики по индексу цели (ответил / переспрашивали / когда спросили), локов нет.
//
// Цели уже отсортированы, так что IP -> индекс ищу бинарным поиском.
// HashMap на паре миллионов адресов съел бы сотни мегабайт.
//
// Что делать с ответами дальше - в report.rs.

use std::collections::{HashMap, HashSet};
use std::io::{self, Write};
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{Context, Result, anyhow, bail};
use pnet_datalink::{Channel, Config, DataLinkReceiver, DataLinkSender};

use crate::iface::Iface;
use crate::packet::{self, Mac};
use crate::privs;
use crate::report::{self, Answer, Report};

// пауза перед повтором, чтобы долетели поздние ответы. Тянется за самым
// долгим RTT: спящему wifi-клиенту 150 мс бывает мало
const ROUND_GAP_MIN: Duration = Duration::from_millis(150);
const ROUND_GAP_MAX: Duration = Duration::from_secs(1);
// столько тишины после последнего запроса - и всё, заканчиваем (если не --full-wait)
const QUIET_MIN: Duration = Duration::from_millis(200);
// как часто приёмник просыпается проверить дедлайн и Ctrl-C
const POLL: Duration = Duration::from_millis(50);
const PROGRESS_EVERY: Duration = Duration::from_millis(200);
const SEND_ATTEMPTS: u32 = 20;
// 0 в sent_at = "ещё не спрашивали"
const NOT_SENT: u64 = 0;
// флаги цели
const ANSWERED: u8 = 1;
const RETRIED: u8 = 2;
// больше этого не храню, только считаю: флуд случайными MAC иначе раздует память
const MAX_MACS_PER_IP: usize = 16;
const MAX_EARLY: usize = 65_536;

pub struct Settings {
    pub rate: u32,      // запросов в секунду
    pub retries: u8,    // доп. раунды для молчащих
    pub wait: Duration, // сколько максимум слушать после последнего запроса
    // слушать весь wait, даже если сеть давно затихла
    pub full_wait: bool,
    // MAC, ответивший за столько адресов и больше, считаю proxy ARP. 0 - выключено.
    pub proxy_threshold: usize,
    // строка прогресса в stderr
    pub progress: bool,
}

pub struct Scanner {
    tx: Box<dyn DataLinkSender>,
    rx: Box<dyn DataLinkReceiver>,
    mac: Mac,
    ip: Ipv4Addr,
}

impl Scanner {
    // Единственное место, где нужны права. `ip` - наш адрес в той подсети,
    // которую сканируем (у интерфейса их может быть несколько).
    pub fn open(iface: &Iface, ip: Ipv4Addr, rate: u32) -> Result<Self> {
        let cfg = Config {
            read_timeout: Some(POLL),
            read_buffer_size: read_buffer_size(rate),
            write_buffer_size: 1 << 12,
            // ответы приходят юникастом нам, чужой трафик не нужен
            promiscuous: false,
            ..Config::default()
        };

        let chan = pnet_datalink::channel(&iface.raw, cfg).map_err(|e| {
            // на macOS без root тут ENOENT, а не EACCES, так что смотрю на euid
            let hint = if privs::is_root() {
                ""
            } else {
                " (needs root, or cap_net_raw on Linux)"
            };
            anyhow!("cannot open {}: {e}{hint}", iface.name)
        })?;

        match chan {
            Channel::Ethernet(tx, rx) => Ok(Scanner {
                tx,
                rx,
                mac: iface.mac,
                ip,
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

        let flags: Vec<AtomicU8> = (0..n).map(|_| AtomicU8::new(0)).collect();
        let sent_at: Vec<AtomicU64> = (0..n).map(|_| AtomicU64::new(NOT_SENT)).collect();
        let sender_done = AtomicBool::new(false);
        let abort = AtomicBool::new(false);

        let shared = Shared {
            flags: &flags,
            sent_at: &sent_at,
            epoch: Instant::now(),
            max_rtt_ns: AtomicU64::new(0),
            position: AtomicU64::new(0),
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

            let mut rcv = Receiver::new(targets, mac, ip, cfg, &shared);
            let r = rcv.drain(rx.as_mut(), &sender_done, &halted);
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
        let ignored = rcv.ignored;
        let (hosts, proxies) = report::analyze(rcv.into_answers(), cfg.proxy_threshold);
        Ok(Report {
            hosts,
            proxies,
            sent,
            unsolicited,
            ignored,
            interrupted,
            elapsed: started.elapsed(),
        })
    }
}

// На macOS/BSD это размер BPF-буфера. На большом rate 64К не хватает и ответы
// теряются. Выше 256К не лезу: если ядро урежет буфер (debug.bpf_maxbufsize),
// pnet получит EINVAL на каждом read.
fn read_buffer_size(rate: u32) -> usize {
    // примерно 100 мс ответов, по 128 байт на кадр с заголовком BPF
    (usize::try_from(rate).unwrap_or(usize::MAX) * 128 / 10).clamp(1 << 16, 1 << 18)
}

struct Shared<'a> {
    flags: &'a [AtomicU8],
    sent_at: &'a [AtomicU64],
    epoch: Instant,
    // самый долгий RTT, что видели: по нему подстраиваются паузы
    max_rtt_ns: AtomicU64,
    // где сейчас отправитель: раунд в старших 32 битах, сколько целей пройдено в младших
    position: AtomicU64,
}

impl Shared<'_> {
    // никогда не возвращает NOT_SENT
    fn now_ns(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_nanos())
            .unwrap_or(u64::MAX)
            .max(1)
    }

    fn max_rtt(&self) -> Duration {
        Duration::from_nanos(self.max_rtt_ns.load(Ordering::Relaxed))
    }

    fn round_gap(&self) -> Duration {
        (self.max_rtt() * 2).clamp(ROUND_GAP_MIN, ROUND_GAP_MAX)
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
        if round > 0 && !sleep_unless(sh.round_gap(), halted) {
            break;
        }

        let mut any = false;
        for (i, &dst) in targets.iter().enumerate() {
            if halted() {
                return Ok(sent);
            }
            sh.position
                .store(u64::from(round) << 32 | (i as u64 + 1), Ordering::Relaxed);
            if sh.flags[i].load(Ordering::Relaxed) & ANSWERED != 0 {
                continue;
            }
            if !pace(&mut next, interval, halted) {
                return Ok(sent);
            }
            packet::set_target(&mut frame, dst);
            if sh.sent_at[i].load(Ordering::Relaxed) != NOT_SENT {
                // переспрашиваем - теперь не понять, на какой запрос придёт ответ.
                // флаг раньше времени, иначе приёмник увидит новое время без флага
                sh.flags[i].fetch_or(RETRIED, Ordering::Relaxed);
            }
            // время пишу до отправки, а то быстрый ответ прилетит раньше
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

struct Receiver<'a> {
    targets: &'a [Ipv4Addr],
    // все разные MAC, ответившие за адрес, в порядке прихода. Только для ответивших
    answers: HashMap<usize, Vec<Answer>>,
    // (цель, MAC) ответов, пришедших до нашего запроса
    early: HashSet<(usize, Mac)>,
    // за какие адреса успел ответить каждый MAC - чтобы ловить прокси прямо во время скана
    by_mac: HashMap<Mac, Vec<usize>>,
    // ответы, отброшенные из-за MAX_MACS_PER_IP / MAX_EARLY
    ignored: u64,
    // когда пришёл последний ответ от кого-то из целей
    last_reply: Option<Instant>,
    progress_shown: bool,
    cfg: &'a Settings,
    mac: Mac,
    ip: Ipv4Addr,
    sh: &'a Shared<'a>,
}

impl<'a> Receiver<'a> {
    fn new(
        targets: &'a [Ipv4Addr],
        mac: Mac,
        ip: Ipv4Addr,
        cfg: &'a Settings,
        sh: &'a Shared<'a>,
    ) -> Self {
        Receiver {
            targets,
            answers: HashMap::new(),
            early: HashSet::new(),
            by_mac: HashMap::new(),
            ignored: 0,
            last_reply: None,
            progress_shown: false,
            cfg,
            mac,
            ip,
            sh,
        }
    }

    fn is_proxy(&self, m: Mac) -> bool {
        self.cfg.proxy_threshold > 0
            && self
                .by_mac
                .get(&m)
                .is_some_and(|v| v.len() >= self.cfg.proxy_threshold)
    }

    fn has_own_answer(&self, i: usize) -> bool {
        self.answers
            .get(&i)
            .is_some_and(|l| l.iter().any(|a| !self.is_proxy(a.mac)))
    }

    // Ранний ответ - ещё не атака, часто это ответ на ARP-запрос самой ОС.
    // Подозрительно, только если на наш запрос этот MAC потом так и не ответил.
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

    // Слушаю, пока идёт отправка, и потом до `wait`. Даже если ответили все,
    // не выхожу: интересен как раз второй ответ с другим MAC. Но если всё
    // затихло, сидеть дальше смысла нет (кроме --full-wait).
    fn drain(
        &mut self,
        rx: &mut dyn DataLinkReceiver,
        sender_done: &AtomicBool,
        halted: &dyn Fn() -> bool,
    ) -> Result<bool> {
        let r = self.drain_inner(rx, sender_done, halted);
        if self.progress_shown {
            // стираю строку прогресса, чтобы она не мешалась с итогами
            let _ = write!(io::stderr(), "\r\x1b[K");
        }
        r
    }

    fn drain_inner(
        &mut self,
        rx: &mut dyn DataLinkReceiver,
        sender_done: &AtomicBool,
        halted: &dyn Fn() -> bool,
    ) -> Result<bool> {
        let mut done_at: Option<Instant> = None;
        let mut next_progress = Instant::now() + PROGRESS_EVERY;
        loop {
            if halted() {
                return Ok(true);
            }
            let now = Instant::now();
            if sender_done.load(Ordering::Acquire) {
                let done = *done_at.get_or_insert(now);
                if now >= done + self.cfg.wait
                    || (!self.cfg.full_wait && self.quiet_since(done, now))
                {
                    return Ok(false);
                }
            }
            if self.cfg.progress && now >= next_progress {
                self.show_progress(done_at.is_some());
                next_progress = now + PROGRESS_EVERY;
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

    // тишина 3 x max RTT после последнего запроса или ответа.
    // Не меньше QUIET_MIN, но и не больше wait - он всё равно главный
    fn quiet_since(&self, done: Instant, now: Instant) -> bool {
        let quiet = (self.sh.max_rtt() * 3).max(QUIET_MIN).min(self.cfg.wait);
        let last = self.last_reply.map_or(done, |t| t.max(done));
        now.duration_since(last) >= quiet
    }

    fn show_progress(&mut self, listening: bool) {
        let found = self.answers.len();
        let line = if listening {
            format!("rarp: waiting for late replies, {found} answered")
        } else {
            let pos = self.sh.position.load(Ordering::Relaxed);
            format!(
                "rarp: round {}/{}, {}/{} addresses, {found} answered",
                (pos >> 32) + 1,
                u32::from(self.cfg.retries) + 1,
                pos & 0xffff_ffff,
                self.targets.len()
            )
        };
        let _ = write!(io::stderr(), "\r\x1b[K{line}");
        self.progress_shown = true;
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
            if self.early.len() < MAX_EARLY {
                self.early.insert((i, r.sender_mac));
            } else {
                self.ignored += 1;
            }
            return;
        }
        let now = self.sh.now_ns();
        self.last_reply = Some(Instant::now());

        let mismatch = r.eth_src != r.sender_mac;
        let list = self.answers.entry(i).or_default();
        if let Some(a) = list.iter_mut().find(|a| a.mac == r.sender_mac) {
            a.mismatch |= mismatch;
            return;
        }
        if list.len() >= MAX_MACS_PER_IP {
            self.ignored += 1;
            return;
        }
        let rtt_ns = now.saturating_sub(sent);
        self.sh.max_rtt_ns.fetch_max(rtt_ns, Ordering::Relaxed);
        list.push(Answer {
            mac: r.sender_mac,
            rtt: Duration::from_nanos(rtt_ns),
            rtt_exact: self.sh.flags[i].load(Ordering::Relaxed) & RETRIED == 0,
            mismatch,
        });

        let threshold = self.cfg.proxy_threshold;
        let seen = self.by_mac.entry(r.sender_mac).or_default();
        seen.push(i);
        let just_became_proxy = threshold > 0 && seen.len() == threshold;

        // Ответ прокси за ответ хоста не считаю: иначе хосту не уйдёт повтор,
        // и если его первый ответ потерялся, он так и останется спрятан за прокси.
        if just_became_proxy {
            // срабатывает один раз на прокси, копия списка тут не страшна
            for j in self.by_mac[&r.sender_mac].clone() {
                if !self.has_own_answer(j) {
                    self.sh.flags[j].fetch_and(!ANSWERED, Ordering::Relaxed);
                }
            }
        } else if !self.is_proxy(r.sender_mac) {
            self.sh.flags[i].fetch_or(ANSWERED, Ordering::Relaxed);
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::Proxy;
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

    fn settings() -> Settings {
        Settings {
            rate: 100_000,
            retries: 1,
            wait: Duration::from_millis(50),
            full_wait: false,
            proxy_threshold: 8,
            progress: false,
        }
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

    fn scan_with(
        net: &[(u8, &[Mac])],
        targets: &[Ipv4Addr],
        early: &[Vec<u8>],
        cfg: &Settings,
    ) -> Report {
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
        Scanner::from_parts(Box::new(tx), Box::new(rx), ME, MY_IP)
            .run(targets, cfg, &AtomicBool::new(false))
            .unwrap()
    }

    fn scan(net: &[(u8, &[Mac])], targets: &[Ipv4Addr], early: &[Vec<u8>]) -> Report {
        scan_with(net, targets, early, &settings())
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
        assert!(
            r.hosts.iter().all(|h| h.rtt_exact),
            "answered on the first try"
        );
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
        assert_eq!(r.visible(false).count(), 3);
        assert_eq!(r.visible(true).count(), 20);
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
            full_wait: true,
            ..settings()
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

    #[test]
    fn flood_of_fake_macs_is_capped() {
        // за .1 "отвечают" 100 разных MAC: в отчёт попадает лимит, остальное считается
        let macs: Vec<Mac> = (0..100).map(|n| Mac([0x00, 0x66, 0, 0, 0, n])).collect();
        let r = scan(&[(1, &macs)], &range(1, 1), &[]);
        assert_eq!(r.hosts[0].conflicts.len(), MAX_MACS_PER_IP - 1);
        assert_eq!(r.ignored, 100 - MAX_MACS_PER_IP as u64);
    }

    #[test]
    fn quiet_network_ends_the_scan_before_wait() {
        let cfg = Settings {
            wait: Duration::from_secs(5),
            ..settings()
        };
        let started = Instant::now();
        let r = scan_with(&[(1, &[mac(1)])], &range(1, 3), &[], &cfg);
        assert_eq!(r.hosts.len(), 1);
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "stopped after {:?}",
            started.elapsed()
        );
    }

    #[test]
    fn wait_shorter_than_quiet_period_is_fine() {
        let cfg = Settings {
            wait: Duration::from_millis(10),
            ..settings()
        };
        let r = scan_with(&[(1, &[mac(1)])], &range(1, 3), &[], &cfg);
        assert_eq!(r.hosts.len(), 1);
    }

    #[test]
    fn full_wait_listens_the_whole_time() {
        let cfg = Settings {
            wait: Duration::from_millis(600),
            full_wait: true,
            ..settings()
        };
        let started = Instant::now();
        scan_with(&[(1, &[mac(1)])], &range(1, 3), &[], &cfg);
        assert!(started.elapsed() >= Duration::from_millis(600));
    }

    // Отдельно от сканера: хост отвечает на первый запрос, когда уже ушёл повтор.
    #[test]
    fn rtt_after_a_retry_is_marked_inexact() {
        let flags = [AtomicU8::new(0)];
        let sent_at = [AtomicU64::new(NOT_SENT)];
        let sh = Shared {
            flags: &flags,
            sent_at: &sent_at,
            epoch: Instant::now(),
            max_rtt_ns: AtomicU64::new(0),
            position: AtomicU64::new(0),
        };
        let cfg = settings();
        let targets = [ip(5)];
        let mut rcv = Receiver::new(&targets, ME, MY_IP, &cfg, &sh);

        sent_at[0].store(sh.now_ns(), Ordering::Release);
        flags[0].fetch_or(RETRIED, Ordering::Relaxed);
        sent_at[0].store(sh.now_ns(), Ordering::Release);
        rcv.handle(&packet::reply(mac(5), mac(5), ip(5), ME, MY_IP));

        let answers = rcv.into_answers();
        assert!(!answers[0].1[0].rtt_exact);
    }

    #[test]
    fn buffer_grows_with_rate_within_limits() {
        assert_eq!(read_buffer_size(1000), 1 << 16);
        assert_eq!(read_buffer_size(100_000), 1 << 18);
        assert!(read_buffer_size(30_000) > 1 << 16);
    }
}
