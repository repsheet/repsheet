//! repsheet-bad-requests: a passive detector that blocks client addresses on
//! a single request no real visitor sends: one addressed to an IP address or
//! to a site this server does not host, one with a method the site does not
//! accept or a request line nginx could not parse, one for a path no site
//! serves (/.env, /.git/config), or (marked, by default) one without a
//! User-Agent.
//!
//! Collectors (repsheet-collector) connect and send one event per request.
//! Unlike repsheet-status-codes there is nothing to count: the first such
//! request decides.

mod paths;
mod rules;

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::Parser;
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use repsheet_event::{Event, parse_duration};
use rules::{Action, Rule, Rules};
use tokio::io::AsyncBufReadExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::mpsc;

/// How long an address this detector just decided about is not decided
/// about again. Long enough to cover nginx's sync (after which events carry
/// the decision in `repsheet`), short enough that a decision an operator
/// clears is made again if the behavior goes on.
const RECENT_MS: i64 = 60_000;
/// Most addresses remembered as recent; beyond this, repeats are written
/// again (and harmlessly skipped by the REPSHEET.CHECK before each write).
const MAX_RECENT: usize = 100_000;

/// Block (or mark) addresses that send requests no real visitor sends.
#[derive(Parser, Debug)]
#[command(version)]
struct Args {
    /// Where collectors connect.
    #[arg(
        long,
        env = "REPSHEET_BAD_REQUESTS_LISTEN",
        default_value = "127.0.0.1:7403"
    )]
    listen: SocketAddr,

    /// Valkey/Redis with the Repsheet module (the primary):
    /// redis://[user:password@]host:port[/db] or unix:///path/to/socket.
    #[arg(long, env = "REPSHEET_REDIS", default_value = "redis://127.0.0.1:6379")]
    redis: String,

    /// The names the site answers to, comma-separated (example.com,
    /// www.example.com). A request for any other Host is bad. Without it,
    /// only a Host that is an IP address is.
    #[arg(long, env = "REPSHEET_BAD_REQUESTS_HOSTS", default_value = "")]
    hosts: String,

    /// What to do about a request whose Host is wrong.
    #[arg(long, env = "REPSHEET_BAD_REQUESTS_HOST_ACTION", value_enum, default_value_t = Action::Block)]
    host_action: Action,

    /// The methods the site accepts, comma-separated.
    #[arg(
        long,
        env = "REPSHEET_BAD_REQUESTS_METHODS",
        default_value = "GET,HEAD,POST,PUT,PATCH,DELETE,OPTIONS"
    )]
    methods: String,

    /// What to do about any other method, or a request line nginx could not
    /// parse.
    #[arg(long, env = "REPSHEET_BAD_REQUESTS_METHOD_ACTION", value_enum, default_value_t = Action::Block)]
    method_action: Action,

    /// Paths no visitor requests: comma-separated globs matched against the
    /// whole path (decoded, lowercase, `..` resolved), where `*` matches
    /// anything. `!pattern` exempts; the last pattern that matches decides.
    /// `default` stands for files no site serves (dotfiles but
    /// /.well-known/, wp-config.php, ...). Add what your site does not have:
    /// default,*.php*,/wp-*
    #[arg(long, env = "REPSHEET_BAD_REQUESTS_PATHS", default_value = "default", value_parser = paths::Paths::parse)]
    paths: paths::Paths,

    /// What to do about a request for one of those paths.
    #[arg(long, env = "REPSHEET_BAD_REQUESTS_PATH_ACTION", value_enum, default_value_t = Action::Block)]
    path_action: Action,

    /// What to do about a request without a User-Agent.
    #[arg(long, env = "REPSHEET_BAD_REQUESTS_NO_USER_AGENT_ACTION", value_enum, default_value_t = Action::Mark)]
    no_user_agent_action: Action,

    /// How long a decision lasts: seconds, or 30m / 1h / 1d.
    #[arg(long, env = "REPSHEET_BAD_REQUESTS_TTL", default_value = "1h", value_parser = parse_duration)]
    ttl: u64,

    /// The author recorded with each decision (BY).
    #[arg(
        long,
        env = "REPSHEET_BAD_REQUESTS_NAME",
        default_value = "bad-requests"
    )]
    name: String,

    /// Prometheus metrics and /healthz.
    #[arg(
        long,
        env = "REPSHEET_BAD_REQUESTS_METRICS",
        default_value = "127.0.0.1:7404"
    )]
    metrics: SocketAddr,
}

impl Args {
    fn rules(&self) -> Result<Rules, String> {
        let hosts: HashSet<String> = rules::list(&self.hosts)
            .iter()
            .map(|h| rules::normalize_host(h))
            .collect();
        let methods: HashSet<String> = rules::list(&self.methods).into_iter().collect();
        if methods.is_empty() {
            return Err("--methods is empty".into());
        }
        Ok(Rules {
            hosts: (!hosts.is_empty()).then_some(hosts),
            methods,
            paths: self.paths.clone(),
            host: self.host_action,
            method: self.method_action,
            path: self.path_action,
            user_agent: self.no_user_agent_action,
        })
    }
}

#[derive(Default)]
struct Stats {
    events: AtomicU64,
    matched: [AtomicU64; 4],
    already_decided: AtomicU64,
    repeats: AtomicU64,
    parse_errors: AtomicU64,
    connections: AtomicU64,
    decisions_block: AtomicU64,
    decisions_mark: AtomicU64,
    decision_errors: AtomicU64,
}

struct Decision {
    addr: String,
    action: Action,
    reason: String,
}

struct Detector {
    rules: Rules,
    /// Addresses decided about lately: the action and until when (ms).
    recent: Mutex<HashMap<String, (Action, i64)>>,
    stats: Stats,
    decisions: mpsc::UnboundedSender<Decision>,
}

impl Detector {
    fn handle(&self, line: &str) {
        let event = match Event::parse(line) {
            Ok(e) => e,
            Err(_) => {
                self.stats.parse_errors.fetch_add(1, Ordering::Relaxed);
                return;
            }
        };
        self.stats.events.fetch_add(1, Ordering::Relaxed);
        let Some(verdict) = self.rules.check(&event) else {
            return;
        };
        for f in &verdict.findings {
            self.stats.matched[f.rule as usize].fetch_add(1, Ordering::Relaxed);
        }
        // Allowed actors are trusted; a request Repsheet already treated at
        // least this strictly needs no new decision.
        if event.repsheet == "allow" || Action::of_status(&event.repsheet) >= verdict.action {
            self.stats.already_decided.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let now = now_ms();
        {
            let mut recent = self.recent.lock().unwrap();
            if let Some(&(action, until)) = recent.get(&event.addr)
                && until > now
                && action >= verdict.action
            {
                self.stats.repeats.fetch_add(1, Ordering::Relaxed);
                return;
            }
            if recent.len() < MAX_RECENT || recent.contains_key(&event.addr) {
                recent.insert(event.addr.clone(), (verdict.action, now + RECENT_MS));
            }
        }
        let _ = self.decisions.send(Decision {
            reason: verdict.reason(),
            addr: event.addr,
            action: verdict.action,
        });
    }

    fn forget(&self, addr: &str) {
        self.recent.lock().unwrap().remove(addr);
    }
}

async fn serve_collector(detector: Arc<Detector>, stream: TcpStream, peer: SocketAddr) {
    detector.stats.connections.fetch_add(1, Ordering::Relaxed);
    tracing::info!("collector connected from {peer}");
    let mut lines = tokio::io::BufReader::new(stream).lines();
    loop {
        match lines.next_line().await {
            Ok(Some(line)) => detector.handle(&line),
            Ok(None) => break,
            Err(e) => {
                tracing::warn!("collector {peer}: {e}");
                break;
            }
        }
    }
    tracing::info!("collector {peer} disconnected");
    detector.stats.connections.fetch_sub(1, Ordering::Relaxed);
}

enum Written {
    Recorded,
    /// Repsheet already allows the address, or treats it at least as
    /// strictly. A new decision would replace that one, so none is written.
    AlreadyDecided(String),
}

async fn write(conn: &ConnectionManager, args: &Args, d: &Decision) -> redis::RedisResult<Written> {
    let mut c = conn.clone();
    let (status, _, _): (String, Option<String>, Option<String>) = redis::cmd("REPSHEET.CHECK")
        .arg(&d.addr)
        .query_async(&mut c)
        .await?;
    if status == "allow" || Action::of_status(&status) >= d.action {
        return Ok(Written::AlreadyDecided(status));
    }
    redis::cmd(d.action.command())
        .arg(&d.addr)
        .arg("REASON")
        .arg(&d.reason)
        .arg("TTL")
        .arg(args.ttl)
        .arg("BY")
        .arg(&args.name)
        .query_async::<redis::Value>(&mut c)
        .await?;
    Ok(Written::Recorded)
}

async fn record_decisions(
    conn: ConnectionManager,
    args: Arc<Args>,
    detector: Arc<Detector>,
    mut rx: mpsc::UnboundedReceiver<Decision>,
) {
    let stats = &detector.stats;
    while let Some(d) = rx.recv().await {
        let mut result = None;
        for attempt in 0..2 {
            match write(&conn, &args, &d).await {
                Ok(w) => {
                    result = Some(w);
                    break;
                }
                Err(e) => {
                    tracing::warn!(
                        "{} {} failed (attempt {}): {e}",
                        d.action.command(),
                        d.addr,
                        attempt + 1
                    );
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        }
        match result {
            Some(Written::Recorded) => {
                match d.action {
                    Action::Mark => &stats.decisions_mark,
                    _ => &stats.decisions_block,
                }
                .fetch_add(1, Ordering::Relaxed);
                tracing::info!("{} {}: {}", d.action.name(), d.addr, d.reason);
            }
            Some(Written::AlreadyDecided(status)) => {
                stats.already_decided.fetch_add(1, Ordering::Relaxed);
                tracing::debug!("{} {}: already {status}", d.action.name(), d.addr);
            }
            None => {
                stats.decision_errors.fetch_add(1, Ordering::Relaxed);
                // Let the address's next bad request try again.
                detector.forget(&d.addr);
            }
        }
    }
}

fn render(d: &Detector) -> String {
    let s = &d.stats;
    let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
    let mut out = String::new();
    let mut metric = |name: &str, kind: &str, help: &str, samples: &[(String, u64)]| {
        out.push_str(&format!(
            "# HELP repsheet_bad_requests_{name} {help}\n# TYPE repsheet_bad_requests_{name} {kind}\n"
        ));
        for (labels, value) in samples {
            out.push_str(&format!("repsheet_bad_requests_{name}{labels} {value}\n"));
        }
    };
    let one = |v: u64| [(String::new(), v)];
    metric(
        "events_total",
        "counter",
        "Events received from collectors.",
        &one(get(&s.events)),
    );
    metric(
        "matched_total",
        "counter",
        "Events that matched a rule (an event can match several).",
        &Rule::ALL.map(|r| {
            (
                format!("{{rule=\"{}\"}}", r.name()),
                get(&s.matched[r as usize]),
            )
        }),
    );
    metric(
        "already_decided_total",
        "counter",
        "Matching events from addresses Repsheet already allowed, or treated at least as strictly.",
        &one(get(&s.already_decided)),
    );
    metric(
        "repeats_total",
        "counter",
        "Matching events from addresses this detector decided about within the last minute.",
        &one(get(&s.repeats)),
    );
    metric(
        "parse_errors_total",
        "counter",
        "Lines from collectors that were not events.",
        &one(get(&s.parse_errors)),
    );
    metric(
        "decisions_total",
        "counter",
        "Decisions recorded.",
        &[
            ("{action=\"block\"}".into(), get(&s.decisions_block)),
            ("{action=\"mark\"}".into(), get(&s.decisions_mark)),
        ],
    );
    metric(
        "decision_errors_total",
        "counter",
        "Decisions that could not be written.",
        &one(get(&s.decision_errors)),
    );
    metric(
        "collectors",
        "gauge",
        "Connected collectors.",
        &one(get(&s.connections)),
    );
    out
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .with_writer(std::io::stderr)
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "repsheet_bad_requests=info".into()),
        )
        .init();
    let args = Arc::new(Args::parse());
    let rules = args.rules()?;

    let client = redis::Client::open(args.redis.as_str())?;
    let config = ConnectionManagerConfig::new()
        .set_connection_timeout(Some(Duration::from_secs(2)))
        .set_response_timeout(Some(Duration::from_secs(5)))
        .set_max_delay(Duration::from_secs(5))
        .set_number_of_retries(1);
    let conn = client.get_connection_manager_lazy(config)?;

    let hosts = match &rules.hosts {
        Some(h) => {
            let mut h: Vec<_> = h.iter().cloned().collect();
            h.sort();
            format!("hosts other than {}", h.join(","))
        }
        None => "IP address hosts".to_string(),
    };
    if rules.paths.is_empty() && rules.path != Action::Off {
        tracing::warn!("--paths is empty: no path is bad");
    }
    let mut methods: Vec<_> = rules.methods.iter().cloned().collect();
    methods.sort();
    tracing::info!(
        "{}: {hosts}; {}: methods other than {}; {}: {} path patterns; {}: no User-Agent (TTL {}s)",
        rules.host.name(),
        rules.method.name(),
        methods.join(","),
        rules.path.name(),
        rules.paths.len(),
        rules.user_agent.name(),
        args.ttl
    );

    let (tx, rx) = mpsc::unbounded_channel();
    let detector = Arc::new(Detector {
        rules,
        recent: Mutex::new(HashMap::new()),
        stats: Stats::default(),
        decisions: tx,
    });
    tokio::spawn(record_decisions(conn, args.clone(), detector.clone(), rx));

    // Forget addresses decided about more than a minute ago.
    {
        let detector = detector.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_secs(5));
            loop {
                tick.tick().await;
                let now = now_ms();
                detector
                    .recent
                    .lock()
                    .unwrap()
                    .retain(|_, &mut (_, until)| until > now);
            }
        });
    }

    let metrics = TcpListener::bind(args.metrics).await?;
    {
        let detector = detector.clone();
        tokio::spawn(repsheet_event::serve_metrics(
            metrics,
            Arc::new(move || render(&detector)),
        ));
    }

    let listener = TcpListener::bind(args.listen).await?;
    tracing::info!("listening on {} for collectors", args.listen);
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                if let Ok((stream, peer)) = accepted {
                    tokio::spawn(serve_collector(detector.clone(), stream, peer));
                }
            }
            _ = repsheet_event::shutdown_signal() => return Ok(()),
        }
    }
}
