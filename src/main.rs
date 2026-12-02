#[cfg(not(unix))]
compile_error!("rarp supports Linux, macOS and the BSDs only");

mod cli;
mod iface;
mod oui;
mod output;
mod packet;
mod privs;
mod scanner;
mod targets;

use std::io::{self, BufWriter, Write};
use std::process::ExitCode;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use anyhow::{Context, Result};
use clap::Parser;

use cli::Args;
use scanner::{Report, Scanner, Settings};

fn main() -> ExitCode {
    let args = Args::parse();
    match run(&args) {
        Ok(Outcome::Finished) => ExitCode::SUCCESS,
        // как у шелла после SIGINT: скрипт видит, что результат неполный
        Ok(Outcome::Interrupted) => ExitCode::from(130),
        Err(e) if is_broken_pipe(&e) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rarp: {e:#}");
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

    let scanner = Scanner::open(&iface)?;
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
            eprintln!("rarp: dropped root, now uid={} gid={}", d.uid, d.gid);
        }
        if targets.off_link > 0 {
            eprintln!(
                "rarp: warning: {} target(s) are outside {} and will only answer via proxy ARP",
                targets.off_link, iface.net
            );
        }
        eprintln!(
            "rarp: {} ({}, {}) -> {} addresses, {} pps, {} retries",
            iface.name,
            iface.mac,
            iface.net,
            targets.addrs.len(),
            args.rate,
            args.retries
        );
    }

    let settings = Settings {
        rate: args.rate,
        retries: args.retries,
        wait: Duration::from_millis(args.wait_ms),
        proxy_threshold: args.proxy_threshold,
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
    eprintln!(
        "rarp: {real} host(s) answered themselves, {scanned} addresses, {} requests in {:.2}s{}",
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
        eprintln!(
            "rarp: {} answers ARP for {} addresses: proxy ARP (router / Wi-Fi with client isolation).",
            p.mac, p.addresses
        );
        eprintln!(
            "rarp:   {hidden} of them got no reply from the host itself, their real MACs are not visible over ARP{}",
            if all { "" } else { " (-a lists them)" }
        );
    }

    let suspicious = report.suspicious();
    if suspicious > 0 {
        eprintln!("rarp: {suspicious} host(s) show signs of ARP spoofing, check the FLAGS column");
    }
    if report.unsolicited > 0 {
        eprintln!(
            "rarp: {} ARP replies arrived before we asked and were not confirmed by the host itself, \
             someone may be poisoning caches",
            report.unsolicited
        );
    }
}

fn is_broken_pipe(e: &anyhow::Error) -> bool {
    e.downcast_ref::<io::Error>()
        .is_some_and(|e| e.kind() == io::ErrorKind::BrokenPipe)
}
