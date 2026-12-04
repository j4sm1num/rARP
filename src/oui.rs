// Производитель по MAC: таблица IEEE (MA-L, MA-M, MA-S), вшитая в бинарь.
// Исходник - data/oui.txt, в компактный массив его превращает build.rs,
// обновляется через scripts/update-oui.sh.

use crate::packet::Mac;

#[allow(clippy::unreadable_literal)]
mod table {
    include!(concat!(env!("OUT_DIR"), "/oui_table.rs"));
}

// Полное название организации из реестра IEEE.
// Для локально администрируемых адресов (рандомизация MAC, VM, контейнеры)
// префикс ничего не значит - там None.
pub fn vendor(mac: Mac) -> Option<&'static str> {
    if mac.is_locally_administered() || mac.is_multicast() {
        return None;
    }
    let m = mac.0;
    let v = u64::from_be_bytes([0, 0, m[0], m[1], m[2], m[3], m[4], m[5]]);
    // самый длинный префикс выигрывает: блоки MA-M/MA-S нарезаны из MA-L.
    // 48-битный адрес: сдвигом оставляю старшие 36 / 28 / 24 бита.
    // После сдвига на 20 и больше остаётся не больше 28 бит, в u32 влезает
    #[allow(clippy::cast_possible_truncation)]
    let (k28, k24) = ((v >> 20) as u32, (v >> 24) as u32);
    find(&table::L36_KEYS, &table::L36_IDS, v >> 12)
        .or_else(|| find(&table::L28_KEYS, &table::L28_IDS, k28))
        .or_else(|| find(&table::L24_KEYS, &table::L24_IDS, k24))
}

fn find<K: Ord + Copy>(keys: &[K], ids: &[u16], key: K) -> Option<&'static str> {
    let i = keys.binary_search(&key).ok()?;
    Some(name(usize::from(ids[i])))
}

fn name(id: usize) -> &'static str {
    let start = if id == 0 {
        0
    } else {
        table::NAME_ENDS[id - 1] as usize
    };
    &table::NAMES[start..table::NAME_ENDS[id] as usize]
}

// Юридические хвосты, которые в узкой колонке таблицы только мешают.
const SUFFIXES: &[&str] = &[
    "inc",
    "incorporated",
    "corp",
    "corporation",
    "co",
    "company",
    "ltd",
    "limited",
    "llc",
    "gmbh",
    "ag",
    "sa",
    "s.a",
    "bv",
    "b.v",
    "nv",
    "n.v",
    "oy",
    "ab",
    "as",
    "a/s",
    "spa",
    "s.p.a",
    "srl",
    "s.r.l",
    "plc",
    "pty",
    "pte",
    "kg",
    "kk",
    "sas",
    "sarl",
];

// Короткое имя для таблицы: "Apple, Inc." -> "Apple", "Ubiquiti Inc" -> "Ubiquiti".
pub fn short(name: &str) -> &str {
    // всё после первой запятой - почти всегда форма собственности
    let mut s = name.split(',').next().unwrap_or(name).trim();
    loop {
        let Some((head, last)) = s.rsplit_once(' ') else {
            return s;
        };
        let word = last.trim_matches(|c: char| c == '.' || c == ',' || c == '(' || c == ')');
        if !SUFFIXES.iter().any(|x| word.eq_ignore_ascii_case(x)) {
            return s;
        }
        s = head.trim_end_matches([',', ' ']);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn known_vendors() {
        assert_eq!(
            vendor(Mac([0x00, 0x11, 0x32, 0x0a, 0x0b, 0x0c])),
            Some("Synology Incorporated")
        );
        assert_eq!(
            vendor(Mac([0x6c, 0xc4, 0x9f, 0xcc, 0xb7, 0xe6])),
            Some("Hewlett Packard Enterprise")
        );
    }

    #[test]
    fn local_and_unknown_have_no_vendor() {
        // U/L бит: префикс случайный
        assert_eq!(vendor(Mac([0x06, 0x17, 0xbe, 0x88, 0x44, 0x1b])), None);
        assert_eq!(vendor(Mac([0x01, 0x00, 0x5e, 0, 0, 1])), None);
    }

    #[test]
    fn names_are_split_correctly() {
        // соседние названия в общей строке не слипаются и не обрезаются
        assert_eq!(name(0), "XEROX CORPORATION");
        for id in 0..table::NAME_ENDS.len() {
            let n = name(id);
            assert!(!n.is_empty() && n.trim() == n, "{id}: {n:?}");
        }
    }

    #[test]
    fn prefix_keys_match_mac_bits() {
        // ключ 28 бит у MA-M: 0xAABBCCD из AA:BB:CC:DE:F0:12, 24 бит: 0xAABBCC
        let keys28 = [0x0AAB_BCCDu32];
        let keys24 = [0x00AA_BBCCu32];
        let v: u64 = 0xAABB_CCDE_F012;
        assert!(find(&keys28, &[0], u32::try_from(v >> 20).unwrap()).is_some());
        assert!(
            find(
                &keys28,
                &[0],
                u32::try_from(0xAABB_CC0E_F012u64 >> 20).unwrap()
            )
            .is_none()
        );
        assert!(find(&keys24, &[0], u32::try_from(v >> 24).unwrap()).is_some());
    }

    #[test]
    fn short_names() {
        for (full, want) in [
            ("Apple, Inc.", "Apple"),
            ("Ubiquiti Inc", "Ubiquiti"),
            ("Synology Incorporated", "Synology"),
            ("Cisco Systems, Inc", "Cisco Systems"),
            ("HUAWEI TECHNOLOGIES CO.,LTD", "HUAWEI TECHNOLOGIES"),
            ("Hewlett Packard Enterprise", "Hewlett Packard Enterprise"),
            ("Raspberry Pi Trading Ltd", "Raspberry Pi Trading"),
            (
                "AVM Audiovisuelles Marketing und Computersysteme GmbH",
                "AVM Audiovisuelles Marketing und Computersysteme",
            ),
            ("Inc", "Inc"),
        ] {
            assert_eq!(short(full), want, "{full}");
        }
    }
}
