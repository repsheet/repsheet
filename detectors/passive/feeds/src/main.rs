//! repsheet-feeds: loads threat feeds into Repsheet as decisions.
//!
//! Each feed is downloaded on its own schedule and reconciled with what this
//! program wrote for it before: new entries are recorded
//! (`REPSHEET.BLOCK 1.10.16.0/20 REASON "Spamhaus DROP SBL256894" TTL ...
//! BY feed:spamhaus-drop`), entries the feed dropped are cleared, and the
//! rest are renewed before they expire. nginx enforces them like any other
//! decision. The actors each feed owns are kept in a set in Valkey,
//! `repsheet-feeds:<feed>`.

mod feed;
mod net;

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, ValueEnum};
use feed::Builtin;
use net::Net;
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use repsheet_event::parse_duration;
use tokio::net::TcpListener;

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum Action {
    Block,
    Mark,
    Off,
}

impl Action {
    fn status(self) -> &'static str {
        match self {
            Action::Block => "block",
            Action::Mark => "mark",
            Action::Off => "off",
        }
    }
    fn command(self) -> &'static str {
        match self {
            Action::Mark => "REPSHEET.MARK",
            _ => "REPSHEET.BLOCK",
        }
    }
}

/// Load threat feeds into Repsheet as decisions.
#[derive(Parser, Debug)]
#[command(version)]
struct Args {
    /// Valkey/Redis with the Repsheet module (the primary).
    #[arg(long, env = "REPSHEET_REDIS", default_value = "redis://127.0.0.1:6379")]
    redis: String,

    /// Spamhaus DROP (IPv4 and IPv6): networks run by criminals or
    /// hijacked. Check https://www.spamhaus.org/drop/terms/ for your use.
    #[arg(long, env = "REPSHEET_FEEDS_SPAMHAUS_DROP", value_enum, default_value_t = Action::Block)]
    spamhaus_drop: Action,

    /// How often to download Spamhaus DROP (Spamhaus asks for no more than
    /// once an hour).
    #[arg(long, env = "REPSHEET_FEEDS_SPAMHAUS_DROP_REFRESH", default_value = "12h", value_parser = refresh)]
    spamhaus_drop_refresh: u64,

    /// Where to download Spamhaus DROP from, comma-separated (a mirror).
    #[arg(
        long,
        env = "REPSHEET_FEEDS_SPAMHAUS_DROP_URLS",
        hide_default_value = true,
        default_value = ""
    )]
    spamhaus_drop_urls: String,

    /// Tor exit nodes. Real people use Tor too: mark (and rate limit) rather
    /// than block.
    #[arg(long, env = "REPSHEET_FEEDS_TOR_EXITS", value_enum, default_value_t = Action::Off)]
    tor_exits: Action,

    /// How often to download the Tor exit list.
    #[arg(long, env = "REPSHEET_FEEDS_TOR_EXITS_REFRESH", default_value = "1h", value_parser = refresh)]
    tor_exits_refresh: u64,

    /// Where to download the Tor exit list from, comma-separated.
    #[arg(
        long,
        env = "REPSHEET_FEEDS_TOR_EXITS_URLS",
        hide_default_value = true,
        default_value = ""
    )]
    tor_exits_urls: String,

    /// Networks no feed may decide about, comma-separated: CIDRs, and list
    /// or JSON files or directories of them (such as the crawler ranges the
    /// bot verifier uses). An entry overlapping one is skipped.
    #[arg(long, env = "REPSHEET_FEEDS_PROTECT", default_value = "")]
    protect: String,

    /// Broadest IPv4 network a feed may decide about.
    #[arg(long, env = "REPSHEET_FEEDS_MIN_PREFIX_V4", default_value_t = 8, value_parser = clap::value_parser!(u8).range(0..=32))]
    min_prefix_v4: u8,

    /// Broadest IPv6 network a feed may decide about.
    #[arg(long, env = "REPSHEET_FEEDS_MIN_PREFIX_V6", default_value_t = 19, value_parser = clap::value_parser!(u8).range(0..=128))]
    min_prefix_v6: u8,

    /// Shortest decision TTL. A feed's decisions last three refreshes, but at
    /// least this: removals are explicit, so the TTL only matters if this
    /// program stops, and a short one would rewrite every entry each time it
    /// is half gone (all 1,300 Tor exits every 90 minutes).
    #[arg(long, env = "REPSHEET_FEEDS_MIN_TTL", default_value = "24h", value_parser = parse_duration)]
    min_ttl: u64,

    /// How long to wait after a failed refresh before trying again.
    #[arg(long, env = "REPSHEET_FEEDS_RETRY", default_value = "10m", value_parser = parse_duration)]
    retry: u64,

    /// Refresh every feed once and exit (non-zero if any failed).
    #[arg(long)]
    once: bool,

    /// Prometheus metrics and /healthz.
    #[arg(long, env = "REPSHEET_FEEDS_METRICS", default_value = "127.0.0.1:7405")]
    metrics: SocketAddr,
}

fn refresh(s: &str) -> Result<u64, String> {
    let secs = parse_duration(s)?;
    if secs < 60 {
        return Err(format!("{s:?}: refresh at most once a minute"));
    }
    Ok(secs)
}

struct Feed {
    builtin: Builtin,
    action: Action,
    urls: Vec<String>,
    refresh: u64,
    /// 3 refreshes, at least --min-ttl: decisions outlive a missed download
    /// or two, and age out if this program stops.
    ttl: u64,
    stats: FeedStats,
}

impl Feed {
    fn by(&self) -> String {
        format!("feed:{}", self.builtin.name)
    }
    fn key(&self) -> String {
        format!("repsheet-feeds:{}", self.builtin.name)
    }
}

#[derive(Default)]
struct FeedStats {
    entries: AtomicU64,
    owned: AtomicU64,
    invalid: AtomicU64,
    rejected_reserved: AtomicU64,
    rejected_too_broad: AtomicU64,
    rejected_protected: AtomicU64,
    added: AtomicU64,
    renewed: AtomicU64,
    cleared: AtomicU64,
    conflicts: AtomicU64,
    removals_held: AtomicU64,
    failures: AtomicU64,
    last_success: AtomicU64,
}

struct Ctx {
    feeds: Vec<Feed>,
    protected: Vec<Net>,
    min_v4: u8,
    min_v6: u8,
    http: reqwest::Client,
    conn: ConnectionManager,
    /// Seconds to wait after a failed refresh.
    retry: u64,
    /// Serializes refreshes: two feeds never write at once.
    writing: tokio::sync::Mutex<()>,
}

/// A decision as REPSHEET.GET returns it.
struct Current {
    status: String,
    reason: String,
    expires: i64,
    by: String,
}

const CHUNK: usize = 500;
const MAX_BODY: usize = 32 << 20;

async fn download(http: &reqwest::Client, url: &str) -> Result<String, String> {
    let resp = http
        .get(url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| format!("{url}: {e}"))?;
    let body = resp.bytes().await.map_err(|e| format!("{url}: {e}"))?;
    if body.len() > MAX_BODY {
        return Err(format!("{url}: larger than {MAX_BODY} bytes"));
    }
    String::from_utf8(body.to_vec()).map_err(|_| format!("{url}: not text"))
}

async fn get_current(
    conn: &ConnectionManager,
    actors: &[&String],
) -> redis::RedisResult<HashMap<String, Current>> {
    let mut out = HashMap::new();
    for chunk in actors.chunks(CHUNK) {
        let mut pipe = redis::pipe();
        for a in chunk {
            pipe.cmd("REPSHEET.GET").arg(a.as_str());
        }
        let mut c = conn.clone();
        let replies: Vec<Option<HashMap<String, String>>> = pipe.query_async(&mut c).await?;
        for (a, reply) in chunk.iter().zip(replies) {
            if let Some(m) = reply {
                let field = |k: &str| m.get(k).cloned().unwrap_or_default();
                out.insert(
                    (*a).clone(),
                    Current {
                        status: field("status"),
                        reason: field("reason"),
                        expires: field("expires").parse().unwrap_or(0),
                        by: field("by"),
                    },
                );
            }
        }
    }
    Ok(out)
}

enum Op<'a> {
    Write(&'a str, &'a str),
    Clear(&'a str),
    Disown(&'a str),
}

async fn apply(conn: &ConnectionManager, feed: &Feed, ops: &[Op<'_>]) -> redis::RedisResult<()> {
    let (by, key) = (feed.by(), feed.key());
    for chunk in ops.chunks(CHUNK) {
        let mut pipe = redis::pipe();
        for op in chunk {
            match *op {
                Op::Write(actor, reason) => {
                    pipe.cmd(feed.action.command())
                        .arg(actor)
                        .arg("REASON")
                        .arg(reason)
                        .arg("TTL")
                        .arg(feed.ttl)
                        .arg("BY")
                        .arg(&by)
                        .ignore();
                    pipe.cmd("SADD").arg(&key).arg(actor).ignore();
                }
                Op::Clear(actor) => {
                    pipe.cmd("REPSHEET.CLEAR")
                        .arg(actor)
                        .arg("BY")
                        .arg(&by)
                        .ignore();
                    pipe.cmd("SREM").arg(&key).arg(actor).ignore();
                }
                Op::Disown(actor) => {
                    pipe.cmd("SREM").arg(&key).arg(actor).ignore();
                }
            }
        }
        let mut c = conn.clone();
        pipe.query_async::<()>(&mut c).await?;
    }
    Ok(())
}

/// How often, and for how long, to retry while Valkey loads its data after
/// a restart (it answers LOADING until then; a large AOF takes a while).
const LOADING_POLL: Duration = Duration::from_secs(2);
const LOADING_LIMIT: Duration = Duration::from_secs(300);

fn is_loading(e: &redis::RedisError) -> bool {
    e.kind() == redis::ErrorKind::Server(redis::ServerErrorKind::BusyLoading)
}

/// Run `query` until Valkey has finished loading, polling every `poll` for
/// at most `limit`; any other result is returned as it is. Without this a
/// restart of Valkey costs each feed a whole --retry.
async fn while_loading<T, F, Fut>(
    name: &str,
    poll: Duration,
    limit: Duration,
    mut query: F,
) -> redis::RedisResult<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = redis::RedisResult<T>>,
{
    let start = tokio::time::Instant::now();
    let mut logged = false;
    loop {
        match query().await {
            Err(e) if is_loading(&e) && start.elapsed() + poll <= limit => {
                if !logged {
                    tracing::info!("{name}: Valkey is loading its data; waiting");
                    logged = true;
                }
                tokio::time::sleep(poll).await;
            }
            result => return result,
        }
    }
}

/// Download one feed and bring its decisions in line with it.
async fn refresh_feed(ctx: &Ctx, feed: &Feed) -> Result<String, String> {
    let b = &feed.builtin;
    let mut entries = vec![];
    let mut invalid = 0;
    let mut complete = true;
    for url in &feed.urls {
        let text = download(&ctx.http, url).await?;
        if let Some(marker) = b.end_marker
            && !text.lines().any(|l| l.trim() == marker)
        {
            complete = false;
        }
        let parsed = feed::parse_list(&text);
        invalid += parsed.invalid;
        entries.extend(parsed.entries);
    }
    let (want, rejected) = feed::usable(b.label, entries, &ctx.protected, ctx.min_v4, ctx.min_v6);

    let _writing = ctx.writing.lock().await;
    let redis_err = |e: redis::RedisError| format!("Valkey: {e}");
    let c = ctx.conn.clone();
    let key = feed.key();
    let owned: HashSet<String> =
        while_loading(feed.builtin.name, LOADING_POLL, LOADING_LIMIT, || {
            let mut c = c.clone();
            let key = key.clone();
            async move { redis::cmd("SMEMBERS").arg(key).query_async(&mut c).await }
        })
        .await
        .map_err(redis_err)?;

    // A short list is a broken download until proven otherwise: add and
    // renew, but remove nothing.
    let held = if !complete {
        Some("the download has no end marker".to_string())
    } else if want.len() < b.min_entries {
        Some(format!(
            "{} entries, expected at least {}",
            want.len(),
            b.min_entries
        ))
    } else if want.len() * 2 < owned.len() {
        Some(format!("{} entries, down from {}", want.len(), owned.len()))
    } else {
        None
    };

    let actors: Vec<&String> = want
        .keys()
        .chain(owned.iter().filter(|a| !want.contains_key(*a)))
        .collect();
    let current = get_current(&ctx.conn, &actors).await.map_err(redis_err)?;
    let now = now_ms();
    let (by, status) = (feed.by(), feed.action.status());
    let renew_before = now + (feed.ttl as i64) * 1000 / 2;

    let mut ops = vec![];
    let (mut added, mut renewed, mut cleared, mut conflicts, mut held_back) = (0, 0, 0, 0, 0);
    for (actor, reason) in &want {
        match current.get(actor) {
            None => {
                ops.push(Op::Write(actor, reason));
                added += 1;
            }
            Some(cur) if cur.by == by => {
                if cur.status != status
                    || cur.reason != *reason
                    || (cur.expires != 0 && cur.expires < renew_before)
                    || !owned.contains(actor)
                {
                    ops.push(Op::Write(actor, reason));
                    renewed += 1;
                }
            }
            // Someone else's decision for this exact actor (an operator's,
            // another detector's): leave it alone.
            Some(_) => {
                conflicts += 1;
                if owned.contains(actor) {
                    ops.push(Op::Disown(actor));
                }
            }
        }
    }
    for actor in owned.iter().filter(|a| !want.contains_key(*a)) {
        if held.is_some() {
            held_back += 1;
            continue;
        }
        match current.get(actor) {
            Some(cur) if cur.by == by => {
                ops.push(Op::Clear(actor));
                cleared += 1;
            }
            _ => ops.push(Op::Disown(actor)),
        }
    }
    apply(&ctx.conn, feed, &ops).await.map_err(redis_err)?;

    let s = &feed.stats;
    let set = |a: &AtomicU64, v: usize| a.store(v as u64, Ordering::Relaxed);
    let add = |a: &AtomicU64, v: usize| a.fetch_add(v as u64, Ordering::Relaxed);
    set(&s.entries, want.len());
    let mut c = ctx.conn.clone();
    let owned_now: usize = redis::cmd("SCARD")
        .arg(feed.key())
        .query_async(&mut c)
        .await
        .map_err(redis_err)?;
    set(&s.owned, owned_now);
    set(&s.invalid, invalid);
    set(&s.rejected_reserved, rejected.reserved);
    set(&s.rejected_too_broad, rejected.too_broad);
    set(&s.rejected_protected, rejected.protected);
    set(&s.removals_held, held_back);
    add(&s.added, added);
    add(&s.renewed, renewed);
    add(&s.cleared, cleared);
    add(&s.conflicts, conflicts);
    s.last_success.store((now / 1000) as u64, Ordering::Relaxed);

    let mut summary = format!(
        "{} entries ({} invalid, {} reserved, {} too broad, {} protected): {added} added, {renewed} renewed, {cleared} cleared, {conflicts} left to other authors",
        want.len(),
        invalid,
        rejected.reserved,
        rejected.too_broad,
        rejected.protected
    );
    if let Some(why) = held {
        summary.push_str(&format!("; {held_back} removals held back: {why}"));
    }
    Ok(summary)
}

async fn run_feed(ctx: Arc<Ctx>, index: usize) {
    let feed = &ctx.feeds[index];
    loop {
        let wait = match refresh_feed(&ctx, feed).await {
            Ok(summary) => {
                tracing::info!("{}: {summary}", feed.builtin.name);
                feed.refresh
            }
            Err(e) => {
                tracing::warn!("{}: refresh failed: {e}", feed.builtin.name);
                feed.stats.failures.fetch_add(1, Ordering::Relaxed);
                feed.refresh.min(ctx.retry)
            }
        };
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
}

fn render(ctx: &Ctx) -> String {
    let mut out = String::new();
    let mut family = |name: &str, kind: &str, help: &str, get: &dyn Fn(&FeedStats) -> u64| {
        out.push_str(&format!(
            "# HELP repsheet_feeds_{name} {help}\n# TYPE repsheet_feeds_{name} {kind}\n"
        ));
        for f in &ctx.feeds {
            out.push_str(&format!(
                "repsheet_feeds_{name}{{feed=\"{}\",action=\"{}\"}} {}\n",
                f.builtin.name,
                f.action.status(),
                get(&f.stats)
            ));
        }
    };
    let g = |a: &AtomicU64| a.load(Ordering::Relaxed);
    family(
        "entries",
        "gauge",
        "Usable entries in the last download.",
        &|s| g(&s.entries),
    );
    family(
        "decisions",
        "gauge",
        "Decisions this feed owns in Valkey.",
        &|s| g(&s.owned),
    );
    family(
        "invalid_entries",
        "gauge",
        "Lines in the last download that were not addresses or networks.",
        &|s| g(&s.invalid),
    );
    family(
        "rejected_reserved",
        "gauge",
        "Entries skipped in the last download: private, loopback or other reserved ranges.",
        &|s| g(&s.rejected_reserved),
    );
    family(
        "rejected_too_broad",
        "gauge",
        "Entries skipped in the last download: broader than the minimum prefix.",
        &|s| g(&s.rejected_too_broad),
    );
    family(
        "rejected_protected",
        "gauge",
        "Entries skipped in the last download: overlapping --protect.",
        &|s| g(&s.rejected_protected),
    );
    family(
        "removals_held",
        "gauge",
        "Entries the last download dropped but that were kept, because it looked incomplete.",
        &|s| g(&s.removals_held),
    );
    family(
        "added_total",
        "counter",
        "Decisions recorded for new entries.",
        &|s| g(&s.added),
    );
    family(
        "renewed_total",
        "counter",
        "Decisions rewritten before they expired.",
        &|s| g(&s.renewed),
    );
    family(
        "cleared_total",
        "counter",
        "Decisions cleared because the feed dropped the entry.",
        &|s| g(&s.cleared),
    );
    family(
        "conflicts_total",
        "counter",
        "Entries skipped because another author has a decision for that actor.",
        &|s| g(&s.conflicts),
    );
    family(
        "failures_total",
        "counter",
        "Refreshes that failed (download or Valkey).",
        &|s| g(&s.failures),
    );
    family(
        "last_success_timestamp_seconds",
        "gauge",
        "When the feed was last refreshed.",
        &|s| g(&s.last_success),
    );
    out
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn urls(spec: &str, builtin: &Builtin) -> Vec<String> {
    let given: Vec<String> = spec
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .collect();
    if given.is_empty() {
        builtin.urls.iter().map(|s| s.to_string()).collect()
    } else {
        given
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "repsheet_feeds=info".into()),
        )
        .init();
    let args = Args::parse();

    let mut feeds = vec![];
    for (builtin, action, refresh, spec) in [
        (
            feed::SPAMHAUS_DROP,
            args.spamhaus_drop,
            args.spamhaus_drop_refresh,
            &args.spamhaus_drop_urls,
        ),
        (
            feed::TOR_EXITS,
            args.tor_exits,
            args.tor_exits_refresh,
            &args.tor_exits_urls,
        ),
    ] {
        if action == Action::Off {
            continue;
        }
        feeds.push(Feed {
            urls: urls(spec, &builtin),
            builtin,
            action,
            refresh,
            ttl: (refresh * 3).max(args.min_ttl),
            stats: FeedStats::default(),
        });
    }
    if feeds.is_empty() {
        return Err("every feed is off".into());
    }
    let protected = feed::load_protected(&args.protect)?;

    let client = redis::Client::open(args.redis.as_str())?;
    let config = ConnectionManagerConfig::new()
        .set_connection_timeout(Some(Duration::from_secs(2)))
        .set_response_timeout(Some(Duration::from_secs(30)))
        .set_max_delay(Duration::from_secs(5))
        .set_number_of_retries(1);
    let conn = client.get_connection_manager_lazy(config)?;
    let http = reqwest::Client::builder()
        .user_agent(concat!("repsheet-feeds/", env!("CARGO_PKG_VERSION")))
        .timeout(Duration::from_secs(60))
        .build()?;

    for f in &feeds {
        tracing::info!(
            "{}: {} every {}s (TTL {}s) from {}",
            f.builtin.name,
            f.action.status(),
            f.refresh,
            f.ttl,
            f.urls.join(", ")
        );
    }
    if !protected.is_empty() {
        tracing::info!("{} protected networks", protected.len());
    }

    let ctx = Arc::new(Ctx {
        feeds,
        protected,
        min_v4: args.min_prefix_v4,
        min_v6: args.min_prefix_v6,
        http,
        conn,
        retry: args.retry,
        writing: tokio::sync::Mutex::new(()),
    });

    if args.once {
        let mut failed = false;
        for f in &ctx.feeds {
            match refresh_feed(&ctx, f).await {
                Ok(summary) => tracing::info!("{}: {summary}", f.builtin.name),
                Err(e) => {
                    tracing::error!("{}: {e}", f.builtin.name);
                    failed = true;
                }
            }
        }
        if failed {
            std::process::exit(1);
        }
        return Ok(());
    }

    let metrics = TcpListener::bind(args.metrics).await?;
    {
        let ctx = ctx.clone();
        tokio::spawn(repsheet_event::serve_metrics(
            metrics,
            Arc::new(move || render(&ctx)),
        ));
    }
    for i in 0..ctx.feeds.len() {
        tokio::spawn(run_feed(ctx.clone(), i));
    }
    repsheet_event::shutdown_signal().await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn loading() -> redis::RedisError {
        (
            redis::ErrorKind::Server(redis::ServerErrorKind::BusyLoading),
            "loading",
        )
            .into()
    }

    async fn run(fail: usize, limit_ms: u64, err: fn() -> redis::RedisError) -> (bool, usize) {
        let calls = AtomicUsize::new(0);
        let r = while_loading(
            "test",
            Duration::from_millis(10),
            Duration::from_millis(limit_ms),
            || {
                let n = calls.fetch_add(1, Ordering::Relaxed);
                async move { if n < fail { Err(err()) } else { Ok(()) } }
            },
        )
        .await;
        (r.is_ok(), calls.load(Ordering::Relaxed))
    }

    #[tokio::test]
    async fn waits_while_valkey_loads() {
        assert_eq!(run(3, 1000, loading).await, (true, 4));
    }

    #[tokio::test]
    async fn gives_up_after_the_limit() {
        let (ok, calls) = run(usize::MAX, 50, loading).await;
        assert!(!ok);
        assert!((4..=6).contains(&calls), "{calls}");
    }

    #[tokio::test]
    async fn other_errors_are_not_retried() {
        let other = || (redis::ErrorKind::Io, "boom").into();
        assert_eq!(run(1, 1000, other).await, (false, 1));
    }
}
