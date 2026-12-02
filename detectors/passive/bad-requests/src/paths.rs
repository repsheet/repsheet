//! Paths no visitor requests: patterns, and the normalization that keeps
//! encodings and dot segments from slipping past them.

/// The patterns `default` stands for: files no site serves to the public.
/// Safe for any site; add patterns for what yours does not have (`*.php` on
/// a site without PHP).
pub const DEFAULTS: &[&str] = &[
    // Dotfiles and dot directories: .env, .git/, .aws/, .ssh/, .DS_Store ...
    "*/.*",
    // ... except RFC 8615's (ACME challenges, security.txt).
    "!/.well-known/*",
    "*/wp-config.php*",
    "*/phpunit/*eval-stdin.php",
    "*/etc/passwd*",
    "*/proc/self/*",
];

#[derive(Debug, Clone, PartialEq)]
struct Pattern {
    /// Lowercase glob: `*` matches anything, `/` included.
    glob: String,
    /// `!`: a path matching it is not bad (unless a later pattern says so).
    exempt: bool,
}

/// An ordered pattern list. As in .gitignore, the last pattern that matches
/// a path decides: `*/.*` then `!/.well-known/*` then `*.php` flags
/// `/.env` and `/.well-known/x.php` but not `/.well-known/acme-challenge/x`.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Paths {
    patterns: Vec<Pattern>,
}

impl Paths {
    /// Comma-separated patterns; `default` stands for [`DEFAULTS`].
    pub fn parse(text: &str) -> Result<Paths, String> {
        let mut patterns = vec![];
        for item in text.split(',').map(str::trim).filter(|s| !s.is_empty()) {
            if item.eq_ignore_ascii_case("default") {
                for d in DEFAULTS {
                    patterns.push(Self::pattern(d)?);
                }
            } else {
                patterns.push(Self::pattern(item)?);
            }
        }
        Ok(Paths { patterns })
    }

    fn pattern(text: &str) -> Result<Pattern, String> {
        let (exempt, glob) = match text.strip_prefix('!') {
            Some(rest) => (true, rest),
            None => (false, text),
        };
        if !(glob.starts_with('/') || glob.starts_with('*')) {
            return Err(format!(
                "path pattern {text:?} must start with / or * (patterns match the whole path)"
            ));
        }
        Ok(Pattern {
            glob: glob.to_lowercase(),
            exempt,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.patterns.is_empty()
    }

    pub fn len(&self) -> usize {
        self.patterns.len()
    }

    /// The pattern that makes the request target bad, if one does.
    pub fn matching(&self, target: &str) -> Option<String> {
        let path = normalize(target)?;
        let last = self.patterns.iter().rev().find(|p| glob(&p.glob, &path))?;
        (!last.exempt).then(|| last.glob.clone())
    }
}

/// The path of a request target as a server would resolve it: no query
/// string, percent-decoded, backslashes as slashes, no empty or `.`
/// segments, `..` applied, lowercase. None for targets that are not paths
/// (`*`, or the authority of a CONNECT).
pub fn normalize(target: &str) -> Option<String> {
    let path = target.split(['?', '#']).next().unwrap_or("");
    if !path.starts_with('/') {
        return None;
    }
    let decoded = percent_decode(path).replace('\\', "/").to_lowercase();
    let mut segments: Vec<&str> = vec![];
    for seg in decoded.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            s => segments.push(s),
        }
    }
    let mut out = String::from("/");
    out.push_str(&segments.join("/"));
    // A trailing slash is part of a directory request: keep it.
    if decoded.ends_with('/') && !segments.is_empty() {
        out.push('/');
    }
    Some(out)
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%'
            && i + 2 < b.len()
            && let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2]))
        {
            out.push(h << 4 | l);
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(c: u8) -> Option<u8> {
    (c as char).to_digit(16).map(|d| d as u8)
}

/// Glob match where `*` matches any run of characters, `/` included.
fn glob(pattern: &str, text: &str) -> bool {
    let (p, t) = (pattern.as_bytes(), text.as_bytes());
    let (mut pi, mut ti) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while ti < t.len() {
        if pi < p.len() && p[pi] == b'*' {
            star = Some((pi, ti));
            pi += 1;
        } else if pi < p.len() && p[pi] == t[ti] {
            pi += 1;
            ti += 1;
        } else if let Some((sp, st)) = star {
            pi = sp + 1;
            ti = st + 1;
            star = Some((sp, st + 1));
        } else {
            return false;
        }
    }
    p[pi..].iter().all(|&c| c == b'*')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        assert!(glob("*/.*", "/.env"));
        assert!(glob("*/.*", "/app/.git/config"));
        assert!(!glob("*/.*", "/style.css"));
        assert!(glob("*.php*", "/wp-login.php"));
        assert!(glob("*.php*", "/x.php.swp"));
        assert!(glob("/wp-*", "/wp-admin/"));
        assert!(!glob("/wp-*", "/blog/wp-admin/"));
        assert!(glob("*/wp-*", "/blog/wp-admin/"));
        assert!(glob("/robots.txt", "/robots.txt"));
        assert!(!glob("/robots.txt", "/robots.txt.bak"));
        assert!(glob("*", "/anything"));
        assert!(glob("*a*b*c", "/xaybzc"));
        assert!(!glob("*a*b*c", "/xaybz"));
    }

    #[test]
    fn normalization() {
        assert_eq!(normalize("/.env?x=1").as_deref(), Some("/.env"));
        assert_eq!(normalize("/%2Eenv").as_deref(), Some("/.env"));
        assert_eq!(normalize("/%2e%2E/.ENV").as_deref(), Some("/.env"));
        assert_eq!(normalize("//a///b").as_deref(), Some("/a/b"));
        assert_eq!(normalize("/a/./b/../c").as_deref(), Some("/a/c"));
        assert_eq!(
            normalize("/../../etc/passwd").as_deref(),
            Some("/etc/passwd")
        );
        assert_eq!(normalize("/.well-known/../.env").as_deref(), Some("/.env"));
        assert_eq!(normalize("\\..\\.git\\config").as_deref(), None); // not a path
        assert_eq!(
            normalize("/a\\..\\.git\\config").as_deref(),
            Some("/.git/config")
        );
        assert_eq!(normalize("/wp-admin/").as_deref(), Some("/wp-admin/"));
        assert_eq!(normalize("/").as_deref(), Some("/"));
        assert_eq!(normalize("/%zz%2").as_deref(), Some("/%zz%2"));
        assert_eq!(normalize("/caf%C3%A9").as_deref(), Some("/café"));
        assert_eq!(normalize("*"), None);
        assert_eq!(normalize("example.com:443"), None);
    }

    #[test]
    fn defaults_flag_secrets_but_not_well_known() {
        let p = Paths::parse("default").unwrap();
        for bad in [
            "/.env",
            "/.env.production",
            "/api/.env",
            "/.git/HEAD",
            "/.aws/credentials",
            "/.ssh/id_rsa",
            "/.DS_Store",
            "/.well-known.php",
            "/.well-known/../.env",
            "/%2eenv",
            "/wp-config.php.bak",
            "/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php",
            "/cgi-bin/../../../../etc/passwd",
            "/@fs/proc/self/environ",
        ] {
            assert!(p.matching(bad).is_some(), "{bad}");
        }
        for good in [
            "/",
            "/index.html",
            "/robots.txt",
            "/.well-known/acme-challenge/abc",
            "/.well-known/security.txt",
            "/wp-login.php",
            "/blog/2024/a.b.c",
            "*",
        ] {
            assert_eq!(p.matching(good), None, "{good}");
        }
        assert_eq!(p.matching("/.env").as_deref(), Some("*/.*"));
    }

    #[test]
    fn last_matching_pattern_wins() {
        let p = Paths::parse("default, *.php*, !/healthz.php").unwrap();
        assert_eq!(p.matching("/.well-known/x.php").as_deref(), Some("*.php*"));
        assert_eq!(p.matching("/.well-known/acme-challenge/x"), None);
        assert_eq!(p.matching("/healthz.php"), None);
        assert_eq!(p.matching("/Shell.PHP").as_deref(), Some("*.php*"));
        let mine = Paths::parse("default,!/.auth/*").unwrap();
        assert_eq!(mine.matching("/.auth/login"), None);
        assert!(mine.matching("/.env").is_some());
    }

    #[test]
    fn parsing() {
        assert!(Paths::parse("").unwrap().is_empty());
        assert_eq!(
            Paths::parse("DEFAULT").unwrap(),
            Paths::parse("default").unwrap()
        );
        for bad in ["wp-login.php", "!.env", "default,x"] {
            assert!(Paths::parse(bad).is_err(), "{bad}");
        }
    }
}
