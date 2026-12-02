// Converts the IEEE registry CSVs (oui.csv, mam.csv, oui36.csv) into data/oui.txt.
// Normally run through scripts/update-oui.sh:
//
//   cargo run --example oui_import -- oui.csv [mam.csv oui36.csv] > data/oui.txt
//
// Output: one "PREFIX<TAB>Organization" per line, sorted, where PREFIX is
// 6, 7 or 9 uppercase hex digits (MA-L 24 bit, MA-M 28 bit, MA-S 36 bit).

use std::collections::BTreeMap;
use std::io::{self, Write};
use std::{env, fs, process};

fn main() {
    let paths: Vec<String> = env::args().skip(1).collect();
    if paths.is_empty() {
        eprintln!("usage: oui_import <oui.csv> [mam.csv] [oui36.csv]");
        process::exit(2);
    }

    let mut table: BTreeMap<String, String> = BTreeMap::new();
    for path in &paths {
        let text = fs::read_to_string(path).unwrap_or_else(|e| {
            eprintln!("{path}: {e}");
            process::exit(1);
        });
        let mut rows = parse_csv(&text).into_iter();
        let header = rows.next().unwrap_or_default();
        if header.get(1).map(String::as_str) != Some("Assignment") {
            eprintln!("{path}: not an IEEE registry CSV");
            process::exit(1);
        }
        for row in rows {
            let (Some(prefix), Some(org)) = (row.get(1), row.get(2)) else {
                continue;
            };
            let prefix = prefix.trim().to_ascii_uppercase();
            let org = org.split_whitespace().collect::<Vec<_>>().join(" ");
            if !matches!(prefix.len(), 6 | 7 | 9)
                || !prefix.bytes().all(|b| b.is_ascii_hexdigit())
                || org.is_empty()
                || skip(&org)
            {
                continue;
            }
            table.insert(prefix, org);
        }
    }

    let mut out = io::BufWriter::new(io::stdout().lock());
    for (prefix, org) in &table {
        writeln!(out, "{prefix}\t{org}").expect("write failed");
    }
    out.flush().expect("write failed");
    eprintln!("{} prefixes", table.len());
}

// Placeholders that say nothing about the device: "Private" blocks and the
// MA-L blocks IEEE splits into MA-M / MA-S (the sub-blocks carry the real owner).
fn skip(org: &str) -> bool {
    org.eq_ignore_ascii_case("private") || org.eq_ignore_ascii_case("IEEE Registration Authority")
}

// RFC 4180: quoted fields, "" inside quotes, newlines allowed inside quotes.
fn parse_csv(text: &str) -> Vec<Vec<String>> {
    let mut rows = Vec::new();
    let mut row = Vec::new();
    let mut field = String::new();
    let mut quoted = false;
    let mut chars = text.chars().peekable();

    while let Some(c) = chars.next() {
        match (quoted, c) {
            (true, '"') if chars.peek() == Some(&'"') => {
                field.push('"');
                chars.next();
            }
            (true, '"') => quoted = false,
            (false, '"') => quoted = true,
            (false, ',') => row.push(std::mem::take(&mut field)),
            (false, '\r') => {}
            (false, '\n') => {
                row.push(std::mem::take(&mut field));
                rows.push(std::mem::take(&mut row));
            }
            (_, c) => field.push(c),
        }
    }
    if !field.is_empty() || !row.is_empty() {
        row.push(field);
        rows.push(row);
    }
    rows
}
