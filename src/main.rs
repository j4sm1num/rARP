#[cfg(not(unix))]
compile_error!("rarp supports Linux, macOS and the BSDs only");

mod cli;
mod iface;
mod oui;
mod output;
mod packet;
mod privs;
mod report;
mod scanner;
mod targets;

use std::io::{self, BufWriter, IsTerminal, Write};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;

use cli::Args;
use report::Report;
use scanner::{Scanner, Settings};

// eprintln! паникует при закрытом stderr (`2>&-`), а падать из-за лога глупо
macro_rules! note {
    ($($arg:tt)*) => {{
        let _ = writeln!(io::stderr(), "rarp: {}", format_args!($($arg)*));
    }};
}

fn main() -> ExitCode {
    let args = Args::parse();
    match run(&args) {
        Ok(Outcome::Finished) => ExitCode::SUCCESS,
        // как у шелла после SIGINT: скрипт видит, что результат неполный
        Ok(Outcome::Interrupted) => ExitCode::from(130),
        Err(e) if is_broken_pipe(&e) => ExitCode::SUCCESS,
        Err(e) => {
            note!("{e:#}");
            ExitCode::FAILURE
        }
    }
}

enum Outcome {
    Finished,
    Interrupted,
}

fn run(args: &Args) -> Result<Outcome> {
    if args.list_interfaces {
        iface::print_list()?;
        return Ok(Outcome::Finished);
    }

    let iface = iface::select(args.interface.as_deref())?;
    let targets = targets::resolve(&args.targets, &iface, args.max_hosts)?;

    let scanner = Scanner::open(&iface, targets.net.ip(), args.rate)?;
    let dropped = privs::drop_root().context("failed to drop privileges")?;

    // ctrlc поднимает свой поток, а права надо сбрасывать пока процесс однопоточный
    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = Arc::clone(&stop);
        ctrlc::set_handler(move || stop.store(true, Ordering::Relaxed))
            .context("cannot install Ctrl-C handler")?;
    }

    let log = !args.quiet;
    if log {
        if let Some(d) = &dropped {
            note!("dropped root, now uid={} gid={}", d.uid, d.gid);
        }
        if targets.off_link > 0 {
            note!(
                "warning: {} target(s) are outside {} and will only answer via proxy ARP",
                targets.off_link,
                targets.net
            );
        }
        note!(
            "{} ({}, {}) -> {} addresses, {} pps, {} retries",
            iface.name,
            iface.mac,
            targets.net,
            targets.addrs.len(),
            args.rate,
            args.retries
        );
    }

    let settings = Settings {
        rate: args.rate,
        retries: args.retries,
        wait: Duration::from_millis(args.wait_ms),
        full_wait: args.full_wait,
        proxy_threshold: args.proxy_threshold,
        progress: log && io::stderr().is_terminal(),
    };
    let report = scanner.run(&targets.addrs, &settings, &stop)?;

    let mut out = BufWriter::new(io::stdout().lock());
    output::write(&mut out, &report, args.format, &iface.name, args.all)?;
    out.flush()?;

    if log {
        summary(&report, targets.addrs.len(), args.all);
    }
    Ok(if report.interrupted {
        Outcome::Interrupted
    } else {
        Outcome::Finished
    })
}

fn summary(report: &Report, scanned: usize, all: bool) {
    let real = report.hosts.iter().filter(|h| !h.proxied).count();
    note!(
        "{real} host(s) answered themselves, {scanned} addresses, {} requests in {:.2}s{}",
        report.sent,
        report.elapsed.as_secs_f64(),
        if report.interrupted {
            " (interrupted)"
        } else {
            ""
        }
    );

    for p in &report.proxies {
        let hidden = report
            .hosts
            .iter()
            .filter(|h| h.proxied && h.mac == p.mac)
            .count();
        note!(
            "{} answers ARP for {} addresses: proxy ARP (router / Wi-Fi with client isolation).",
            p.mac,
            p.addresses
        );
        note!(
            "  {hidden} of them got no reply from the host itself, their real MACs are not visible over ARP{}",
            if all { "" } else { " (-a lists them)" }
        );
    }

    let suspicious = report.suspicious();
    if suspicious > 0 {
        note!("{suspicious} host(s) show signs of ARP spoofing, check the FLAGS column");
    }
    if report.unsolicited > 0 {
        note!(
            "{} ARP replies arrived before we asked and were not confirmed by the host itself, \
             someone may be poisoning caches",
            report.unsolicited
        );
    }
    if report.ignored > 0 {
        note!(
            "{} replies with yet more MACs for the same address were ignored, \
             the network looks flooded with fake ARP replies",
            report.ignored
        );
    }
    if report.hosts.iter().any(|h| !h.rtt_exact) {
        note!("an RTT marked with > is a lower bound: the host only answered after a retry");
    }
}

fn is_broken_pipe(e: &anyhow::Error) -> bool {
    e.downcast_ref::<io::Error>()
        .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe)
}
