use clap::Parser;

use crate::output::Format;

/// Fast ARP scanner. Finds live hosts and their MAC addresses on the local segment.
// clippy ругается на кучу bool, но это просто флаги
#[allow(clippy::struct_excessive_bools)]
#[derive(Parser, Debug)]
#[command(name = "rarp", version, about, after_help = EXAMPLES)]
pub struct Args {
    /// What to scan: CIDR, range or address, comma separated or repeated.
    /// Defaults to the whole subnet of the selected interface.
    #[arg(value_name = "TARGET")]
    pub targets: Vec<String>,

    /// Interface to use. Defaults to the one holding the default route.
    #[arg(short, long, value_name = "NAME")]
    pub interface: Option<String>,

    /// Requests per second.
    #[arg(short, long, value_name = "PPS", default_value_t = 1000,
          value_parser = clap::value_parser!(u32).range(1..=100_000))]
    pub rate: u32,

    /// Additional rounds for hosts that did not answer.
    #[arg(short = 'R', long, value_name = "N", default_value_t = 2,
          value_parser = clap::value_parser!(u8).range(0..=10))]
    pub retries: u8,

    /// Longest time to keep listening after the last request, in milliseconds.
    /// rarp stops earlier once the network has gone quiet, unless --full-wait is given.
    #[arg(short, long = "wait", value_name = "MS", default_value_t = 1000,
          value_parser = clap::value_parser!(u64).range(10..=60_000))]
    pub wait_ms: u64,

    /// Always listen for the whole --wait, to catch spoofed replies that come late.
    #[arg(long)]
    pub full_wait: bool,

    /// Output format.
    #[arg(short = 'o', long = "output", value_enum, default_value_t = Format::Table)]
    pub format: Format,

    /// Show every address answered by a proxy instead of one summary line (table output).
    #[arg(short, long)]
    pub all: bool,

    /// A MAC answering for this many addresses or more is treated as proxy ARP. 0 disables.
    #[arg(long, value_name = "N", default_value_t = 8, value_parser = parse_proxy_threshold)]
    pub proxy_threshold: usize,

    /// Refuse to scan more addresses than this.
    #[arg(long, value_name = "N", default_value_t = 65_536,
          value_parser = clap::value_parser!(u32).range(1..=16_777_216))]
    pub max_hosts: u32,

    /// List network interfaces and exit.
    #[arg(short, long)]
    pub list_interfaces: bool,

    /// Print results only, no progress or summary on stderr.
    #[arg(short, long)]
    pub quiet: bool,
}

// 1 значило бы "любой MAC - прокси": все хосты спрятались бы за (proxy)
fn parse_proxy_threshold(s: &str) -> Result<usize, String> {
    match s.parse::<usize>() {
        Ok(n) if n != 1 => Ok(n),
        Ok(_) => Err("must be 0 (off) or at least 2".into()),
        Err(e) => Err(e.to_string()),
    }
}

const EXAMPLES: &str = "\
Examples:
  sudo rarp                          scan the local subnet
  sudo rarp -i eth0 10.0.0.0/24      pick interface and range
  sudo rarp 192.168.1.1-50,192.168.1.200
  sudo rarp -o json | jq '.hosts[] | select(.flags | length > 0)'";

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Args, clap::Error> {
        Args::try_parse_from(std::iter::once("rarp").chain(args.iter().copied()))
    }

    #[test]
    fn definition_is_valid() {
        <Args as clap::CommandFactory>::command().debug_assert();
    }

    #[test]
    fn proxy_threshold_of_one_is_rejected() {
        assert!(parse(&["--proxy-threshold", "1"]).is_err());
        assert_eq!(
            parse(&["--proxy-threshold", "0"]).unwrap().proxy_threshold,
            0
        );
        assert_eq!(
            parse(&["--proxy-threshold", "2"]).unwrap().proxy_threshold,
            2
        );
        assert_eq!(parse(&[]).unwrap().proxy_threshold, 8);
    }
}
