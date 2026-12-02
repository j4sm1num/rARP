// Turns data/oui.txt into a compact static table (see src/oui.rs).
//
// The text file stays readable and diff-friendly in git; the binary gets
// deduplicated names (one vendor often owns hundreds of prefixes) and sorted
// integer keys that can be binary searched without any parsing at runtime.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::path::Path;
use std::{env, fs};

fn main() {
    let src = "data/oui.txt";
    println!("cargo::rerun-if-changed={src}");
    let text = fs::read_to_string(src).expect("data/oui.txt is missing");

    let mut names: Vec<&str> = Vec::new();
    let mut name_ids: HashMap<&str, u16> = HashMap::new();
    // (prefix value, name id) per prefix length: 24, 28, 36 bits
    let mut tables: [Vec<(u64, u16)>; 3] = Default::default();

    for (n, line) in text.lines().enumerate() {
        let (prefix, name) = line
            .split_once('\t')
            .unwrap_or_else(|| panic!("{src}:{}: expected PREFIX<TAB>NAME", n + 1));
        let slot = match prefix.len() {
            6 => 0,
            7 => 1,
            9 => 2,
            _ => panic!("{src}:{}: prefix must be 6, 7 or 9 hex digits", n + 1),
        };
        let value = u64::from_str_radix(prefix, 16)
            .unwrap_or_else(|_| panic!("{src}:{}: bad hex prefix", n + 1));
        let id = *name_ids.entry(name).or_insert_with(|| {
            names.push(name);
            u16::try_from(names.len() - 1).expect("more than 65535 vendor names")
        });
        tables[slot].push((value, id));
    }

    // Плотная раскладка, без выравнивания и толстых указателей:
    //   NAMES       все названия подряд одной строкой
    //   NAME_ENDS   где кончается i-е название (байтовое смещение)
    //   Lxx_KEYS    отсортированные префиксы, Lxx_IDS - номер названия для каждого
    let mut out = String::new();
    let blob: String = names.concat();
    writeln!(out, "pub static NAMES: &str = {blob:?};").unwrap();
    let mut end = 0usize;
    let ends: Vec<String> = names
        .iter()
        .map(|n| {
            end += n.len();
            end.to_string()
        })
        .collect();
    write_array(&mut out, "NAME_ENDS", "u32", &ends);

    for (slot, (ident, key_ty)) in [("L24", "u32"), ("L28", "u32"), ("L36", "u64")]
        .into_iter()
        .enumerate()
    {
        let t = &mut tables[slot];
        t.sort_unstable();
        t.dedup_by_key(|e| e.0);
        let keys: Vec<String> = t.iter().map(|(k, _)| format!("0x{k:x}")).collect();
        let ids: Vec<String> = t.iter().map(|(_, id)| id.to_string()).collect();
        write_array(&mut out, &format!("{ident}_KEYS"), key_ty, &keys);
        write_array(&mut out, &format!("{ident}_IDS"), "u16", &ids);
    }

    let dest = Path::new(&env::var("OUT_DIR").unwrap()).join("oui_table.rs");
    fs::write(dest, out).unwrap();
}

fn write_array(out: &mut String, ident: &str, ty: &str, items: &[String]) {
    writeln!(out, "pub static {ident}: [{ty}; {}] = [", items.len()).unwrap();
    for chunk in items.chunks(16) {
        writeln!(out, "    {},", chunk.join(", ")).unwrap();
    }
    out.push_str("];\n");
}
