use std::io::{self, Write};

use clap::ValueEnum;

use crate::oui;
use crate::packet::Mac;
use crate::report::{Host, Report};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum Format {
    Table,
    Json,
    Csv,
}

pub fn write(
    out: &mut impl Write,
    report: &Report,
    format: Format,
    iface: &str,
    all: bool,
) -> io::Result<()> {
    match format {
        Format::Table => table(out, report, all),
        Format::Json => json(out, report, iface),
        Format::Csv => csv(out, &report.hosts),
    }
}

// короткие теги, одинаковые для всех форматов
fn flags(h: &Host) -> Vec<&'static str> {
    let mut f = Vec::new();
    if h.proxied {
        f.push("proxy-arp");
    }
    if !h.conflicts.is_empty() {
        f.push("ip-conflict");
    }
    if h.shared_mac {
        f.push("shared-mac");
    }
    if h.header_mismatch {
        f.push("eth-mismatch");
    }
    if h.mac.is_locally_administered() {
        f.push("local-mac");
    }
    f
}

fn rtt_ms(h: &Host) -> f64 {
    h.rtt.as_secs_f64() * 1000.0
}

fn mac_list(h: &Host) -> Vec<String> {
    h.conflicts.iter().map(ToString::to_string).collect()
}

// ">" - ответил только после повтора, реальный RTT больше
fn rtt_cell(h: &Host) -> String {
    let mark = if h.rtt_exact { "" } else { ">" };
    format!("{mark}{:.2} ms", rtt_ms(h))
}

const RTT_WIDTH: usize = 10;
const VENDOR_WIDTH: usize = 24;

// короткое имя, обрезанное под колонку таблицы
fn vendor_cell(mac: Mac) -> String {
    let Some(name) = oui::vendor(mac).map(oui::short) else {
        return String::new();
    };
    if name.chars().count() <= VENDOR_WIDTH {
        return name.to_string();
    }
    let mut s: String = name.chars().take(VENDOR_WIDTH - 1).collect();
    s.truncate(s.trim_end().len());
    s.push('~');
    s
}

fn table(out: &mut impl Write, report: &Report, all: bool) -> io::Result<()> {
    writeln!(
        out,
        "{:<15}  {:<17}  {:>RTT_WIDTH$}  {:<VENDOR_WIDTH$}  FLAGS",
        "IP", "MAC", "RTT", "VENDOR"
    )?;

    // без -a прокси схлопывается в одну строку, иначе он забивает весь экран
    for h in report.visible(all) {
        let rtt = rtt_cell(h);
        let mut ip = h.ip.to_string();
        let mut note = flags(h).join(",");
        // в схлопнутой строке IP хоста нет смысла - это просто первый адрес из тех,
        // за которые ответил прокси, а не его собственный
        if h.proxied && !all {
            if let Some(p) = report.proxy_for(h.mac) {
                ip = "(proxy)".into();
                note = format!(
                    "{note}, answers for {} addresses in {} - {}",
                    p.addresses, p.first, p.last
                );
            }
        }
        if !h.conflicts.is_empty() {
            note = format!("{note} (also: {})", mac_list(h).join(", "));
        }
        let line = format!(
            "{ip:<15}  {:<17}  {rtt:>RTT_WIDTH$}  {:<VENDOR_WIDTH$}  {note}",
            h.mac.to_string(),
            vendor_cell(h.mac)
        );
        writeln!(out, "{}", line.trim_end())?;
    }
    Ok(())
}

fn csv(out: &mut impl Write, hosts: &[Host]) -> io::Result<()> {
    // новые колонки только в конец, чтобы не сдвигать прежние
    writeln!(out, "ip,mac,rtt_ms,flags,conflicting_macs,vendor,rtt_exact")?;
    for h in hosts {
        writeln!(
            out,
            "{},{},{:.3},{},{},{},{}",
            h.ip,
            h.mac,
            rtt_ms(h),
            flags(h).join(";"),
            mac_list(h).join(";"),
            csv_field(oui::vendor(h.mac).unwrap_or("")),
            h.rtt_exact
        )?;
    }
    Ok(())
}

// в названиях бывают запятые и кавычки ("Apple, Inc.") - по RFC 4180
fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn json_vendor(out: &mut impl Write, mac: Mac) -> io::Result<()> {
    write!(out, ",\"vendor\":")?;
    match oui::vendor(mac) {
        Some(v) => json_str(out, v),
        None => write!(out, "null"),
    }
}

fn json(out: &mut impl Write, report: &Report, iface: &str) -> io::Result<()> {
    write!(out, "{{\"interface\":")?;
    json_str(out, iface)?;
    write!(out, ",\"hosts\":[")?;
    for (i, h) in report.hosts.iter().enumerate() {
        if i > 0 {
            write!(out, ",")?;
        }
        write!(
            out,
            "{{\"ip\":\"{}\",\"mac\":\"{}\",\"rtt_ms\":{:.3},\"rtt_exact\":{},\"flags\":",
            h.ip,
            h.mac,
            rtt_ms(h),
            h.rtt_exact
        )?;
        json_list(out, flags(h))?;
        write!(out, ",\"conflicting_macs\":")?;
        json_list(out, mac_list(h))?;
        json_vendor(out, h.mac)?;
        write!(out, "}}")?;
    }
    write!(out, "],\"proxies\":[")?;
    for (i, p) in report.proxies.iter().enumerate() {
        let sep = if i > 0 { "," } else { "" };
        write!(
            out,
            "{sep}{{\"mac\":\"{}\",\"addresses\":{},\"first\":\"{}\",\"last\":\"{}\"",
            p.mac, p.addresses, p.first, p.last
        )?;
        json_vendor(out, p.mac)?;
        write!(out, "}}")?;
    }
    writeln!(
        out,
        "],\"unsolicited_replies\":{},\"ignored_replies\":{},\"sent\":{},\"elapsed_ms\":{},\"interrupted\":{}}}",
        report.unsolicited,
        report.ignored,
        report.sent,
        report.elapsed.as_millis(),
        report.interrupted
    )
}

// внутри только IP, MAC и наши теги - экранировать там нечего
fn json_list<T: std::fmt::Display>(
    out: &mut impl Write,
    items: impl IntoIterator<Item = T>,
) -> io::Result<()> {
    write!(out, "[")?;
    for (i, x) in items.into_iter().enumerate() {
        write!(out, "{}\"{x}\"", if i > 0 { "," } else { "" })?;
    }
    write!(out, "]")
}

// имя интерфейса приходит от ОС, мало ли что там
fn json_str(out: &mut impl Write, s: &str) -> io::Result<()> {
    write!(out, "\"")?;
    for c in s.chars() {
        match c {
            '"' => write!(out, "\\\"")?,
            '\\' => write!(out, "\\\\")?,
            c if (c as u32) < 0x20 => write!(out, "\\u{:04x}", c as u32)?,
            c => write!(out, "{c}")?,
        }
    }
    write!(out, "\"")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Mac;
    use crate::report::Proxy;
    use std::net::Ipv4Addr;
    use std::time::Duration;

    // префикс Apple: в названии есть запятая, проверяю экранирование в CSV
    const GW: Mac = Mac([0x00, 0x03, 0x93, 0, 0, 1]);

    fn host(n: u8, mac: Mac) -> Host {
        Host {
            ip: Ipv4Addr::new(10, 0, 0, n),
            mac,
            rtt: Duration::from_micros(1500),
            rtt_exact: true,
            conflicts: vec![],
            header_mismatch: false,
            shared_mac: false,
            proxied: false,
        }
    }

    fn report() -> Report {
        let mut a = host(2, Mac([0x02, 0, 0, 0, 0, 2]));
        a.conflicts = vec![Mac([0, 0x11, 0x22, 0x33, 0x44, 0x55])];
        let mut hosts = vec![a];
        for n in 10..13 {
            let mut p = host(n, GW);
            p.proxied = true;
            hosts.push(p);
        }
        Report {
            hosts,
            proxies: vec![Proxy {
                mac: GW,
                addresses: 3,
                first: Ipv4Addr::new(10, 0, 0, 10),
                last: Ipv4Addr::new(10, 0, 0, 12),
            }],
            sent: 7,
            unsolicited: 0,
            ignored: 0,
            interrupted: true,
            elapsed: Duration::from_millis(1234),
        }
    }

    fn render(format: Format, all: bool) -> String {
        let mut buf = Vec::new();
        write(&mut buf, &report(), format, "en\"0", all).unwrap();
        String::from_utf8(buf).unwrap()
    }

    #[test]
    fn json_shape() {
        let s = render(Format::Json, false);
        assert!(s.starts_with(
            "{\"interface\":\"en\\\"0\",\"hosts\":[{\"ip\":\"10.0.0.2\",\"mac\":\"02:00:00:00:00:02\",\
             \"rtt_ms\":1.500,\"rtt_exact\":true,\"flags\":[\"ip-conflict\",\"local-mac\"],\
             \"conflicting_macs\":[\"00:11:22:33:44:55\"],\"vendor\":null},"
        ));
        assert!(s.ends_with(
            "\"proxies\":[{\"mac\":\"00:03:93:00:00:01\",\"addresses\":3,\
             \"first\":\"10.0.0.10\",\"last\":\"10.0.0.12\",\"vendor\":\"Apple, Inc.\"}],\
             \"unsolicited_replies\":0,\"ignored_replies\":0,\"sent\":7,\"elapsed_ms\":1234,\
             \"interrupted\":true}\n"
        ));
    }

    #[test]
    fn inexact_rtt_is_marked() {
        let mut h = host(2, GW);
        h.rtt = Duration::from_millis(101);
        assert_eq!(rtt_cell(&h), "101.00 ms");
        h.rtt_exact = false;
        assert_eq!(rtt_cell(&h), ">101.00 ms");
        assert!(rtt_cell(&h).len() <= RTT_WIDTH);
    }

    #[test]
    fn csv_lists_everything() {
        let s = render(Format::Csv, false);
        assert_eq!(s.lines().count(), 5);
        assert_eq!(
            s.lines().nth(1).unwrap(),
            "10.0.0.2,02:00:00:00:00:02,1.500,ip-conflict;local-mac,00:11:22:33:44:55,,true"
        );
        assert_eq!(
            s.lines().nth(2).unwrap(),
            "10.0.0.10,00:03:93:00:00:01,1.500,proxy-arp,,\"Apple, Inc.\",true"
        );
    }

    #[test]
    fn table_collapses_proxy() {
        let short = render(Format::Table, false);
        assert_eq!(short.lines().count(), 3);
        assert!(short.contains("(proxy)"));
        assert!(short.lines().next().unwrap().contains("VENDOR"));
        // короткое имя без ", Inc."; у local-mac производителя нет
        assert!(short.lines().nth(2).unwrap().contains("  Apple  "));
        assert!(!short.lines().nth(1).unwrap().contains("Apple"));
        assert!(short.contains("proxy-arp, answers for 3 addresses in 10.0.0.10 - 10.0.0.12"));

        let full = render(Format::Table, true);
        assert_eq!(full.lines().count(), 5);
    }
}
