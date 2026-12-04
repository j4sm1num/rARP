# rARP

`rarp` is a small, fast ARP scanner written in Rust. It sweeps the local
Ethernet segment, finds live hosts and their MAC addresses, and flags
replies that look like ARP spoofing.

I wrote it because I wanted something like `arp-scan` that is one static-ish
binary, has no runtime dependencies, gives up root once it no longer needs it,
and produces output I can pipe into `jq` without regex tricks.

```
$ sudo rarp
rarp: dropped root, now uid=501 gid=20
rarp: en0 (a4:83:e7:12:34:56, 192.168.1.23/24) -> 253 addresses, 1000 pps, 2 retries
IP               MAC                       RTT  VENDOR                    FLAGS
192.168.1.1      f4:92:bf:aa:bb:01     1.12 ms  Ubiquiti
192.168.1.10     b8:27:eb:3c:4d:5e     2.87 ms  Raspberry Pi Foundation
192.168.1.14     3e:1f:a0:77:12:9c   >41.03 ms                            local-mac
192.168.1.40     00:11:32:0a:0b:0c     0.96 ms  Synology                  ip-conflict (also: de:ad:be:ef:00:01)
rarp: 4 host(s) answered themselves, 253 addresses, 751 requests in 1.27s
rarp: an RTT marked with > is a lower bound: the host only answered after a retry
rarp: 1 host(s) show signs of ARP spoofing, check the FLAGS column
```

On a network with proxy ARP (common for office Wi-Fi with client isolation)
it looks like this instead:

```
$ sudo rarp
rarp: en0 (a4:83:e7:5a:10:2c, 10.20.1.37/23) -> 509 addresses, 1000 pps, 2 retries
IP               MAC                       RTT  VENDOR                    FLAGS
(proxy)          00:1a:1e:7f:00:01     1.40 ms  Hewlett Packard Enterpr~  proxy-arp, answers for 507 addresses in 10.20.0.1 - 10.20.1.254
10.20.1.142      9a:3c:51:e0:4b:08     3.10 ms                            shared-mac,local-mac
10.20.1.143      9a:3c:51:e0:4b:08     3.22 ms                            shared-mac,local-mac
rarp: 2 host(s) answered themselves, 509 addresses, 1523 requests in 2.04s
rarp: 00:1a:1e:7f:00:01 answers ARP for 507 addresses: proxy ARP (router / Wi-Fi with client isolation).
rarp:   507 of them got no reply from the host itself, their real MACs are not visible over ARP (-a lists them)
```

That is not a bug in the scanner. The access point answers on behalf of every
address, so ARP simply can't see the clients behind it. `arp -an` shows the
same picture.

## Features

- Scans a /24 in about 1.3 seconds with the default settings (three rounds at
  1000 pps). Rate, retries and wait time are all adjustable.
- Picks the interface behind the default route on its own, or uses `-i`.
  VPN tunnels are skipped, VM and Docker bridges are only a last resort. If no interface is
  usable, it says why (for example, macOS hiding the real MAC from a process
  that isn't root).
- Interfaces with several IPv4 addresses work: by default the subnet of the
  address the default route goes out from is scanned, and explicit targets are
  asked from whichever own address shares their subnet.
- Targets as CIDR, ranges (`10.0.0.5-10.0.0.80`, `10.0.0.5-80`) or single
  addresses, mixed and comma separated. Duplicates are removed and the
  addresses are scanned in ascending order, whatever order they were given in.
- Retries go only to hosts that have not answered yet.
- Keeps listening after every host has answered, so a second, different reply
  for the same IP still gets caught. The pause between rounds and the final
  listening time follow the slowest RTT seen: a fast wired LAN is done quickly,
  sleepy Wi-Fi clients get more time. `--full-wait` always listens the whole
  `--wait`.
- RTT is measured from the request the reply belongs to. If a host only answered
  after a retry, there is no telling which request it was answering, so the RTT
  is shown as a lower bound (`>41.03 ms`, `"rtt_exact": false` in JSON).
- A flood of fake replies can't eat memory: at most 16 MACs are kept per address,
  the rest are only counted (`ignored_replies`).
- Shows progress on stderr while scanning, when stderr is a terminal.
- Recognises proxy ARP. A MAC answering for a whole range is reported once, and
  if a host answers for itself next to the proxy, the host's own MAC wins.
- Keeps replies for addresses that haven't been asked yet out of the table.
  If the host later answers our own request with the same MAC, it was just the
  OS resolving that address for itself; otherwise the reply is counted as
  unsolicited, a cache poisoning pattern.
- Shows the vendor of every MAC address from the IEEE registry, built into the
  binary, so it works offline. See
  [Vendor lookup](#vendor-lookup).
- Output as an aligned table, JSON or CSV. Results go to stdout and logs to
  stderr, so pipes stay clean.
- Ctrl-C stops the scan within a fraction of a second, even at very low rates,
  and still prints what was found.
- Runs on Linux, macOS, FreeBSD, OpenBSD, NetBSD and DragonFly.

## Flags in the output

| flag           | meaning |
|----------------|---------|
| `proxy-arp`    | Only a proxy answered for this address (see `--proxy-threshold`). The device may or may not exist; its real MAC is hidden. |
| `ip-conflict`  | More than one MAC answered for this IP. Either a real address conflict or someone is poisoning ARP caches. The other MACs are listed. Proxy replies don't count here. |
| `shared-mac`   | The same MAC answers for a few IPs (fewer than the proxy threshold). Normal for a host with aliases or a VM host, suspicious otherwise (a classic MITM sign). |
| `eth-mismatch` | The Ethernet source address differs from the sender address inside the ARP payload. Legitimate stacks don't do that, crafted packets often do. |
| `local-mac`    | Locally administered address (U/L bit set). Usually a phone with MAC randomisation, a VM or a container. Worth a look on networks where that is not expected. |

None of these prove an attack on their own. Treat them as a reason to look closer.

Besides the per-host flags, the summary on stderr (and `unsolicited_replies` in
JSON) counts **unsolicited replies**: replies that arrived for an address before
`rarp` asked for it, and whose MAC the host did not confirm when it was asked.
Replies to the operating system's own ARP lookups are recognised and ignored.

## Installation

You need Rust 1.85 or newer (cargo checks this itself). The installer builds as
your user and only calls `sudo`/`doas` to copy the binary.

```sh
git clone <repo-url> rARP && cd rARP
./install.sh                 # Linux, macOS, FreeBSD, OpenBSD, NetBSD, DragonFly
```

Options: `--prefix DIR` (default `/usr/local`), `--uninstall`, and on Linux
`--setcap` to run without sudo (see below). It uses `doas` if there is no `sudo`.
macOS needs the Xcode Command Line Tools for the linker.

Building by hand works too:

```sh
cargo build --release
sudo install -m 0755 target/release/rarp /usr/local/bin/
```

## Usage

```sh
sudo rarp                                   # whole subnet of the default interface
sudo rarp -i eth1                           # a different interface
sudo rarp 10.0.0.0/24 10.0.1.1-20           # explicit targets
sudo rarp -r 200 -R 4 -w 2000               # slow and thorough, for flaky Wi-Fi
sudo rarp -q -o csv > hosts.csv
sudo rarp -o json | jq -r '.hosts[] | select(.flags | index("ip-conflict")) | .ip'
rarp -l                                     # list interfaces, no root needed*
```

\* On macOS a process without root sees `02:00:00:00:00:00` instead of the real
MAC addresses, so `rarp -l` without sudo may show that placeholder.

| option | default | |
|--------|---------|---|
| `-i, --interface <NAME>` | default route | interface to scan from |
| `-r, --rate <PPS>`       | 1000 | requests per second (1-100000) |
| `-R, --retries <N>`      | 2    | extra rounds for silent hosts (0-10) |
| `-w, --wait <MS>`        | 1000 | longest listen time after the last request; stops earlier once the network is quiet |
| `--full-wait`            | | always listen for the whole `--wait` (to catch late spoofed replies) |
| `-o, --output <FORMAT>`  | table | `table`, `json` or `csv` |
| `-a, --all`              | | list every proxied address instead of one summary row |
| `--proxy-threshold <N>`  | 8 | a MAC answering for N+ addresses counts as proxy ARP, `0` turns it off (`1` is rejected) |
| `--max-hosts <N>`        | 65536 | safety limit on the number of targets (up to 16777216) |
| `-l, --list-interfaces`  | | list interfaces and exit |
| `-q, --quiet`            | | no progress or log lines on stderr |

The exit code is 0 on a finished scan (also when nothing answered), 1 on errors
and 130 when the scan was stopped with Ctrl-C. An interrupted scan still prints
what was found so far, the summary line ends with `(interrupted)`, and JSON
output marks it with `"interrupted":true`.

### JSON format

```json
{"interface":"en0","hosts":[
  {"ip":"192.168.1.40","mac":"00:11:32:0a:0b:0c","rtt_ms":0.961,"rtt_exact":true,
   "flags":["ip-conflict"],"conflicting_macs":["de:ad:be:ef:00:01"],
   "vendor":"Synology Incorporated"}
 ],
 "proxies":[],
 "unsolicited_replies":0,"ignored_replies":0,"sent":751,"elapsed_ms":1268,
 "interrupted":false}
```

JSON and CSV always contain every address, proxied ones included (flag `proxy-arp`).
`proxies` lists each detected proxy MAC with the number of addresses it answered
for and the lowest and highest of them (`first`, `last`). `sent` is the number of
requests sent, `elapsed_ms` the duration of the scan. `vendor` (on hosts and
proxies) is the full organization name from the IEEE registry, or `null`.
`rtt_exact` is `false` when the host only answered after a retry and `rtt_ms`
is a lower bound. `ignored_replies` counts replies dropped by the flood limit.

CSV columns: `ip,mac,rtt_ms,flags,conflicting_macs,vendor,rtt_exact`. New
columns are only ever added at the end. Lists inside a column are separated by
`;`. The vendor is quoted when it contains a comma (`"Apple, Inc."`).

### Vendor lookup

The vendor comes from the IEEE registries of MAC prefixes: MA-L (24 bit),
MA-M (28 bit) and MA-S (36 bit); the longest matching prefix wins. The table
is compiled into the binary (about 750 KB), so lookups need no files and no
network. The bundled `data/oui.txt` currently holds the MA-L registry (about
40 000 prefixes); MA-M and MA-S are picked up as soon as the table is
regenerated with their CSVs.

- The table column shows a shortened name (`Apple, Inc.` → `Apple`) cut to 24
  characters; JSON and CSV carry the full name.
- Locally administered addresses (flag `local-mac`: randomized phone MACs,
  VMs, containers) have no vendor, because their prefix is not registered.
- The vendor is whoever registered the prefix, usually the maker of the network
  chip or the device. A spoofed MAC shows the vendor it imitates.

The data lives in `data/oui.txt` and is refreshed with:

```sh
./scripts/update-oui.sh                    # download from standards-oui.ieee.org
./scripts/update-oui.sh oui.csv mam.csv    # or use CSVs downloaded in a browser
```

IEEE sometimes rejects scripted downloads (HTTP 418). In that case download
`oui.csv`, `mam.csv` and `oui36.csv` from <https://standards-oui.ieee.org/> in a
browser and pass them to the script. Rebuild `rarp` afterwards.

## Privileges

Sending raw Ethernet frames needs root (or `CAP_NET_RAW` on Linux). `rarp` only
needs it for one thing, opening the socket, and gives it up right after:

- started via `sudo` or `doas`: switches to the calling user (`SUDO_UID`/`SUDO_GID`
  or `DOAS_USER`);
- installed setuid root: switches back to the real uid/gid of whoever ran it;
- started as plain root: switches to `nobody` (and says so if that user is missing);
- started with file capabilities on Linux: clears all capability sets.

Supplementary groups are dropped too, and the program checks that it can't get
root back before it continues. All packet parsing happens after that point.

On Linux you can skip sudo altogether:

```sh
./install.sh --setcap
```

Keep in mind that this lets **any** local user run the scanner. On a shared
machine, restrict the binary to a group:

```sh
sudo chgrp netadmin /usr/local/bin/rarp && sudo chmod 0750 /usr/local/bin/rarp
```

## How it works

1. Expand the targets into a sorted list without duplicates. Replies are
   matched to targets by binary search, so even millions of targets need only
   a few bytes of state each.
2. Build one 42-byte ARP who-has frame and patch only the target IP for every request.
3. A sender thread pushes frames out on an absolute schedule, so the average
   rate stays exact even when `sleep` is coarse. When the kernel buffer is
   full (`ENOBUFS`, common on macOS) it backs off instead of failing. If
   sending fails for good, the scan ends at once with an error.
4. The main thread reads replies from the same socket. A reply only counts if
   it is a well-formed IPv4-over-Ethernet ARP reply, addressed to our IP,
   for one of the targets, and with a sane unicast sender MAC. Replies for
   targets that have not been asked yet are set aside, not counted.
5. Sender and receiver share two flat atomic arrays: per-target flags
   ("answered", "asked more than once") and "last asked at", plus the slowest
   RTT seen so far. There are no locks on the hot path.
6. The pause between rounds is twice the slowest RTT (150 ms to 1 s). After the
   last round the receiver listens until nothing has arrived for three times the
   slowest RTT (at least 200 ms), and never longer than `--wait`. Then the
   set-aside early replies are compared with what the hosts actually answered,
   proxies are detected, and the results are checked for conflicts and
   shared MACs.
7. On macOS and the BSDs the BPF read buffer grows with `--rate` (64 to 256 KiB),
   so bursts of replies at high rates are not dropped.

The interface is opened in non-promiscuous mode, because replies come unicast to us.

## Tuning

- **Wired LAN:** the defaults are fine. `-r 5000` is still polite on gigabit.
- **Wi-Fi:** sleeping clients and APs that rate limit broadcasts lose replies.
  Lower the rate and raise the retries: `-r 200 -R 4 -w 2000`.
- **Large ranges** (/16): about 65k requests per round. Expect a minute or
  so at 1000 pps. Raise `--max-hosts` if you really mean something bigger.

## Limitations

- IPv4 only. IPv6 uses NDP, which is a different tool.
- No 802.1Q VLAN tags. Scan from a VLAN subinterface (`eth0.10`) instead.
- Windows isn't supported.
- ARP doesn't cross routers. Targets outside the interface subnet will only
  answer if something on the segment does proxy ARP, and `rarp` warns about them.
- Proxy ARP is recognised by count (`--proxy-threshold`). On a scan that was
  interrupted early, or a range smaller than the threshold, a proxy shows up
  as `shared-mac` instead.
- On a proxy ARP network the router's own address is listed among the proxied
  ones: its reply looks exactly like the replies it gives for everybody else.

## Development

```sh
cargo test
cargo clippy --all-targets    # pedantic lints are enabled in Cargo.toml
```

```
src/
  main.rs      entry point, wiring
  cli.rs       command line
  iface.rs     interface discovery
  targets.rs   target parsing and expansion
  packet.rs    ARP frame building and parsing
  scanner.rs   sender/receiver loop
  privs.rs     dropping root and capabilities
  oui.rs       MAC vendor lookup
  output.rs    table / json / csv
build.rs       compiles data/oui.txt into a compact lookup table
data/oui.txt   IEEE MAC prefix registry (generated)
examples/oui_import.rs   IEEE CSV -> data/oui.txt converter
scripts/update-oui.sh    refreshes data/oui.txt
install.sh     installer for Linux, macOS, BSD
```

## Legal

Only scan networks you own or are explicitly allowed to test. ARP scanning is
noisy and easy to spot by IDS and switch security features.
