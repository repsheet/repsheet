//! The feeds this program knows, the list format they share, and the ranges
//! no feed may touch.

use std::collections::HashMap;
use std::path::Path;

use crate::net::Net;

pub struct Builtin {
    pub name: &'static str,
    /// Starts every reason.
    pub label: &'static str,
    pub urls: &'static [&'static str],
    /// A line every complete download of each URL contains. Without it the
    /// download is treated as cut short: nothing is removed.
    pub end_marker: Option<&'static str>,
    /// Fewer entries than this is a broken download, not a shorter list.
    pub min_entries: usize,
}

pub const SPAMHAUS_DROP: Builtin = Builtin {
    name: "spamhaus-drop",
    label: "Spamhaus DROP",
    urls: &[
        "https://www.spamhaus.org/drop/drop.txt",
        "https://www.spamhaus.org/drop/dropv6.txt",
    ],
    end_marker: Some("; EOF"),
    min_entries: 500,
};

pub const TOR_EXITS: Builtin = Builtin {
    name: "tor-exits",
    label: "Tor exit",
    urls: &["https://check.torproject.org/torbulkexitlist"],
    end_marker: None,
    min_entries: 300,
};

/// One list: an address or network per line, then optionally a comment
/// (`;` or `#`) whose first word becomes part of the reason
/// (`1.10.16.0/20 ; SBL256894`). Lines that are only comments are skipped.
pub struct Parsed {
    pub entries: Vec<(Net, String)>,
    pub invalid: usize,
}

pub fn parse_list(text: &str) -> Parsed {
    let mut out = Parsed {
        entries: vec![],
        invalid: 0,
    };
    for line in text.lines() {
        let (data, note) = match line.find([';', '#']) {
            Some(i) => (&line[..i], &line[i + 1..]),
            None => (line, ""),
        };
        let Some(token) = data.split_whitespace().next() else {
            continue;
        };
        match Net::parse(token) {
            Ok(net) => {
                let note = note.split_whitespace().next().unwrap_or("");
                out.entries.push((net, note.chars().take(64).collect()));
            }
            Err(_) => out.invalid += 1,
        }
    }
    out
}

/// Networks no feed decision may overlap: CIDRs, and files or directories of
/// them. A file is a list (as above) or JSON, from which every string that
/// parses as a network is taken: the crawler range files search engines
/// publish (`{"prefixes":[{"ipv4Prefix":"66.249.64.0/27"}]}`) work as is.
pub fn load_protected(spec: &str) -> Result<Vec<Net>, String> {
    let mut nets = vec![];
    for item in spec.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        if let Ok(net) = Net::parse(item) {
            nets.push(net);
            continue;
        }
        let path = Path::new(item);
        let files: Vec<_> = if path.is_dir() {
            let mut f: Vec<_> = std::fs::read_dir(path)
                .map_err(|e| format!("{item}: {e}"))?
                .filter_map(|e| e.ok().map(|e| e.path()))
                .filter(|p| p.is_file())
                .collect();
            f.sort();
            f
        } else if path.is_file() {
            vec![path.to_path_buf()]
        } else {
            return Err(format!(
                "--protect {item:?} is not a network, a file or a directory"
            ));
        };
        for file in files {
            let text =
                std::fs::read_to_string(&file).map_err(|e| format!("{}: {e}", file.display()))?;
            let before = nets.len();
            match serde_json::from_str::<serde_json::Value>(&text) {
                Ok(json) => json_networks(&json, &mut nets),
                Err(_) => nets.extend(parse_list(&text).entries.into_iter().map(|(n, _)| n)),
            }
            if nets.len() == before {
                return Err(format!("{}: no networks in it", file.display()));
            }
        }
    }
    Ok(nets)
}

fn json_networks(v: &serde_json::Value, out: &mut Vec<Net>) {
    match v {
        serde_json::Value::String(s) if s.contains('/') => {
            if let Ok(net) = Net::parse(s) {
                out.push(net);
            }
        }
        serde_json::Value::Array(a) => a.iter().for_each(|v| json_networks(v, out)),
        serde_json::Value::Object(o) => o.values().for_each(|v| json_networks(v, out)),
        _ => {}
    }
}

#[derive(Debug, Default, PartialEq)]
pub struct Rejected {
    pub reserved: usize,
    pub too_broad: usize,
    pub protected: usize,
}

/// Every entry a feed may decide about, by actor, with its reason. The
/// first reason for an actor listed twice wins.
pub fn usable(
    label: &str,
    entries: Vec<(Net, String)>,
    protected: &[Net],
    min_v4: u8,
    min_v6: u8,
) -> (HashMap<String, String>, Rejected) {
    let mut rejected = Rejected::default();
    let mut out = HashMap::new();
    for (net, note) in entries {
        let min = if net.is_v4() { min_v4 } else { min_v6 };
        if net.prefix() < min {
            rejected.too_broad += 1;
        } else if net.reserved().is_some() {
            rejected.reserved += 1;
        } else if protected.iter().any(|p| p.overlaps(&net)) {
            rejected.protected += 1;
        } else {
            let reason = if note.is_empty() {
                label.to_string()
            } else {
                format!("{label} {note}")
            };
            out.entry(net.to_string()).or_insert(reason);
        }
    }
    (out, rejected)
}

#[cfg(test)]
mod tests {
    use super::*;

    const DROP: &str = "; Spamhaus DROP List 2026/12/02 - (c) 2026 The Spamhaus Project SLU
; https://www.spamhaus.org/drop/drop.txt
1.10.16.0/20 ; SBL256894
1.19.0.0/16 ; SBL434604
not-a-network ; SBL1
2001:678:254::/48 ; SBL697648
; EOF
";

    #[test]
    fn lists() {
        let p = parse_list(DROP);
        assert_eq!(p.invalid, 1);
        let got: Vec<_> = p
            .entries
            .iter()
            .map(|(n, s)| (n.to_string(), s.as_str()))
            .collect();
        assert_eq!(
            got,
            [
                ("1.10.16.0/20".to_string(), "SBL256894"),
                ("1.19.0.0/16".to_string(), "SBL434604"),
                ("2001:678:254::/48".to_string(), "SBL697648"),
            ]
        );
        let tor = parse_list("171.25.193.25\n80.67.167.81\n\n# comment\n");
        assert_eq!(tor.entries.len(), 2);
        assert_eq!(tor.entries[0].1, "");
    }

    #[test]
    fn usable_entries_and_reasons() {
        let mut entries = parse_list(DROP).entries;
        for s in [
            "10.0.0.0/8",
            "1.0.0.0/7",
            "66.249.64.0/24",
            "192.0.2.1",
            "1.19.0.0/16",
        ] {
            entries.push((Net::parse(s).unwrap(), String::new()));
        }
        let protected = [Net::parse("66.249.64.0/27").unwrap()];
        let (ok, rejected) = usable("Spamhaus DROP", entries, &protected, 8, 19);
        assert_eq!(
            rejected,
            Rejected {
                reserved: 2,
                too_broad: 1,
                protected: 1
            }
        );
        assert_eq!(ok.len(), 3);
        assert_eq!(ok["1.10.16.0/20"], "Spamhaus DROP SBL256894");
        assert_eq!(ok["1.19.0.0/16"], "Spamhaus DROP SBL434604"); // first wins
        let (tor, _) = usable("Tor exit", parse_list("171.25.193.25").entries, &[], 8, 19);
        assert_eq!(tor["171.25.193.25"], "Tor exit");
    }

    #[test]
    fn protected_from_json_lists_and_cidrs() {
        let dir = std::env::temp_dir().join(format!("repsheet-feeds-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("googlebot.json"),
            r#"{"creationTime":"x","prefixes":[{"ipv4Prefix":"66.249.64.0/27"},{"ipv6Prefix":"2001:4860:4801:10::/64"}]}"#,
        )
        .unwrap();
        std::fs::write(dir.join("mine.txt"), "203.0.113.0/24 ; office\n").unwrap();
        let nets = load_protected(&format!("{},198.51.100.7", dir.display())).unwrap();
        let s: Vec<_> = nets.iter().map(|n| n.to_string()).collect();
        assert_eq!(
            s,
            [
                "66.249.64.0/27",
                "2001:4860:4801:10::/64",
                "203.0.113.0/24",
                "198.51.100.7"
            ]
        );
        std::fs::write(dir.join("empty.json"), "{}").unwrap();
        assert!(load_protected(&dir.display().to_string()).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
        assert!(load_protected("/no/such/file").is_err());
        assert!(load_protected("").unwrap().is_empty());
    }
}
