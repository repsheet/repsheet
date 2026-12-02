//! The rules: what about a single request gives its sender away.

use std::collections::HashSet;
use std::net::IpAddr;

use clap::ValueEnum;
use repsheet_event::Event;

use crate::paths::Paths;

/// What a rule does when it matches. Ordered from weakest to strongest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, ValueEnum)]
pub enum Action {
    Off,
    Mark,
    Block,
}

impl Action {
    pub fn name(self) -> &'static str {
        match self {
            Action::Off => "off",
            Action::Mark => "mark",
            Action::Block => "block",
        }
    }

    pub fn command(self) -> &'static str {
        match self {
            Action::Mark => "REPSHEET.MARK",
            _ => "REPSHEET.BLOCK",
        }
    }

    /// The strength of a status Repsheet reports (`$repsheet_status`,
    /// `REPSHEET.CHECK`): what nginx already does for the address.
    /// `allow` is handled separately: nothing overrides it.
    pub fn of_status(status: &str) -> Action {
        match status {
            "block" => Action::Block,
            "mark" => Action::Mark,
            _ => Action::Off,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Rule {
    Host,
    Method,
    Path,
    UserAgent,
}

impl Rule {
    pub const ALL: [Rule; 4] = [Rule::Host, Rule::Method, Rule::Path, Rule::UserAgent];

    pub fn name(self) -> &'static str {
        match self {
            Rule::Host => "host",
            Rule::Method => "method",
            Rule::Path => "path",
            Rule::UserAgent => "user_agent",
        }
    }
}

#[derive(Debug, PartialEq)]
pub struct Finding {
    pub rule: Rule,
    pub reason: String,
}

#[derive(Debug, PartialEq)]
pub struct Verdict {
    pub action: Action,
    /// Every rule that matched, strongest first.
    pub findings: Vec<Finding>,
}

impl Verdict {
    pub fn reason(&self) -> String {
        self.findings
            .iter()
            .map(|f| f.reason.as_str())
            .collect::<Vec<_>>()
            .join("; ")
    }
}

pub struct Rules {
    /// The names this site answers to. None: only IP addresses are wrong.
    pub hosts: Option<HashSet<String>>,
    pub methods: HashSet<String>,
    pub paths: Paths,
    pub host: Action,
    pub method: Action,
    pub path: Action,
    pub user_agent: Action,
}

impl Rules {
    pub fn action(&self, rule: Rule) -> Action {
        match rule {
            Rule::Host => self.host,
            Rule::Method => self.method,
            Rule::Path => self.path,
            Rule::UserAgent => self.user_agent,
        }
    }

    /// What, if anything, to do about the request's sender.
    pub fn check(&self, e: &Event) -> Option<Verdict> {
        let mut found: Vec<(Action, Finding)> = vec![];
        let mut add = |rule: Rule, reason: Option<String>| {
            let action = self.action(rule);
            if action != Action::Off
                && let Some(reason) = reason
            {
                found.push((action, Finding { rule, reason }));
            }
        };
        // Without a request line nginx read no headers either: their absence
        // says nothing more.
        let parsed = !e.method.is_empty();
        if parsed {
            add(Rule::Host, self.host_problem(&e.host));
        }
        add(Rule::Method, self.method_problem(&e.method));
        if parsed {
            add(Rule::Path, self.path_problem(&e.uri));
            add(
                Rule::UserAgent,
                e.ua.trim().is_empty().then(|| "no User-Agent".to_string()),
            );
        }
        let action = found.iter().map(|(a, _)| *a).max()?;
        found.sort_by_key(|(a, _)| std::cmp::Reverse(*a));
        Some(Verdict {
            action,
            findings: found.into_iter().map(|(_, f)| f).collect(),
        })
    }

    fn host_problem(&self, host: &str) -> Option<String> {
        let name = normalize_host(host);
        let ip = is_ip_literal(&name);
        let wrong = match &self.hosts {
            Some(hosts) => !hosts.contains(&name),
            None => ip,
        };
        if !wrong {
            return None;
        }
        Some(if ip {
            format!("Host {} is an IP address", shown(host))
        } else {
            format!("Host {} is not a site served here", shown(host))
        })
    }

    fn path_problem(&self, target: &str) -> Option<String> {
        let pattern = self.paths.matching(target)?;
        let path = target.split(['?', '#']).next().unwrap_or("");
        Some(format!("path {} matches {pattern:?}", shown(path)))
    }

    fn method_problem(&self, method: &str) -> Option<String> {
        if method.is_empty() {
            Some("request line nginx could not parse".to_string())
        } else if !self.methods.contains(method) {
            Some(format!("method {} not allowed", shown(method)))
        } else {
            None
        }
    }
}

/// `$host` is already lowercase without a port; a trailing dot is the same
/// name.
pub fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// An address instead of a name: `203.0.113.9`, `[2001:db8::1]`, and the
/// forms only scanners use, like `203.000.113.009`.
fn is_ip_literal(host: &str) -> bool {
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return inner.parse::<IpAddr>().is_ok();
    }
    host.parse::<IpAddr>().is_ok()
        || (!host.is_empty() && host.bytes().all(|b| b.is_ascii_digit() || b == b'.'))
}

/// Client-supplied text, safe and short enough for a reason.
fn shown(text: &str) -> String {
    const MAX: usize = 80;
    let mut out: String = text
        .chars()
        .take(MAX)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect();
    if text.chars().count() > MAX {
        out.push('…');
    }
    format!("{out:?}")
}

/// A comma-separated list, trimmed, empty items dropped.
pub fn list(text: &str) -> Vec<String> {
    text.split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(host: &str, method: &str, ua: &str) -> Event {
        Event {
            time: 1.0,
            addr: "203.0.113.9".into(),
            status: 404,
            method: method.into(),
            host: host.into(),
            uri: "/".into(),
            ua: ua.into(),
            repsheet: String::new(),
        }
    }

    fn rules(hosts: Option<&str>) -> Rules {
        Rules {
            hosts: hosts.map(|h| list(h).iter().map(|s| normalize_host(s)).collect()),
            methods: list("GET,HEAD").into_iter().collect(),
            paths: Paths::parse("default").unwrap(),
            host: Action::Block,
            method: Action::Block,
            path: Action::Block,
            user_agent: Action::Mark,
        }
    }

    #[test]
    fn ordinary_requests_pass() {
        let r = rules(Some("example.com, www.example.com"));
        assert_eq!(r.check(&event("example.com", "GET", "Mozilla/5.0")), None);
        assert_eq!(r.check(&event("WWW.Example.com.", "HEAD", "curl/8")), None);
        assert_eq!(rules(None).check(&event("anything.test", "GET", "x")), None);
    }

    #[test]
    fn ip_hosts() {
        for host in [
            "203.0.113.9",
            "[2001:db8::1]",
            "203.000.113.009",
            "2001:db8::1",
        ] {
            for r in [rules(None), rules(Some("example.com"))] {
                let v = r.check(&event(host, "GET", "x")).expect(host);
                assert_eq!(v.action, Action::Block);
                assert_eq!(v.reason(), format!("Host {host:?} is an IP address"));
            }
        }
        // Listing an address makes it a name this site answers to.
        assert_eq!(
            rules(Some("203.0.113.9")).check(&event("203.0.113.9", "GET", "x")),
            None
        );
    }

    #[test]
    fn unknown_hosts_only_with_a_host_list() {
        let v = rules(Some("example.com"))
            .check(&event("icanhazip.com", "GET", "x"))
            .unwrap();
        assert_eq!(
            v.reason(),
            r#"Host "icanhazip.com" is not a site served here"#
        );
        assert_eq!(
            rules(Some("example.com"))
                .check(&event("_", "GET", "x"))
                .unwrap()
                .action,
            Action::Block
        );
        assert_eq!(rules(None).check(&event("icanhazip.com", "GET", "x")), None);
    }

    #[test]
    fn methods() {
        let r = rules(None);
        let v = r.check(&event("example.com", "CONNECT", "x")).unwrap();
        assert_eq!(
            (v.action, v.reason()),
            (Action::Block, r#"method "CONNECT" not allowed"#.into())
        );
        let v = r.check(&event("", "", "")).unwrap();
        assert_eq!(v.reason(), "request line nginx could not parse");
        // Methods are case-sensitive in HTTP.
        assert!(r.check(&event("example.com", "get", "x")).is_some());
    }

    #[test]
    fn strongest_action_wins_and_every_reason_is_kept() {
        let r = rules(Some("example.com"));
        let v = r.check(&event("example.com", "GET", "")).unwrap();
        assert_eq!(
            (v.action, v.reason()),
            (Action::Mark, "no User-Agent".into())
        );
        let v = r.check(&event("203.0.113.9", "CONNECT", "")).unwrap();
        assert_eq!(v.action, Action::Block);
        assert_eq!(
            v.findings.iter().map(|f| f.rule).collect::<Vec<_>>(),
            [Rule::Host, Rule::Method, Rule::UserAgent]
        );
        assert_eq!(
            v.reason(),
            r#"Host "203.0.113.9" is an IP address; method "CONNECT" not allowed; no User-Agent"#
        );
    }

    #[test]
    fn rules_can_be_turned_off() {
        let mut r = rules(Some("example.com"));
        r.user_agent = Action::Off;
        assert_eq!(r.check(&event("example.com", "GET", "")), None);
        r.host = Action::Off;
        let v = r.check(&event("1.2.3.4", "CONNECT", "")).unwrap();
        assert_eq!(v.findings.len(), 1);
    }

    #[test]
    fn client_text_is_cleaned_up() {
        let long = "a".repeat(200);
        let v = rules(Some("example.com"))
            .check(&event(&long, "GET", "x"))
            .unwrap();
        assert!(v.reason().len() < 140, "{}", v.reason());
        let v = rules(Some("example.com"))
            .check(&event("evil\n.com", "GET", "x"))
            .unwrap();
        assert_eq!(v.reason(), r#"Host "evil?.com" is not a site served here"#);
    }

    #[test]
    fn paths() {
        let r = rules(Some("example.com"));
        let mut e = event("example.com", "GET", "x");
        e.uri = "/%2Eenv?debug=1".into();
        let v = r.check(&e).unwrap();
        assert_eq!(
            (v.action, v.reason()),
            (Action::Block, r#"path "/%2Eenv" matches "*/.*""#.into())
        );
        e.uri = "/.well-known/acme-challenge/token".into();
        assert_eq!(r.check(&e), None);
        // Several rules: the path is listed with the others.
        let mut e = event("203.0.113.9", "GET", "");
        e.uri = "/.git/config".into();
        let v = r.check(&e).unwrap();
        assert_eq!(
            v.findings.iter().map(|f| f.rule).collect::<Vec<_>>(),
            [Rule::Host, Rule::Path, Rule::UserAgent]
        );
    }
}
