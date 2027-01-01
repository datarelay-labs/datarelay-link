//! Public web data plane. It holds visitor connections and nothing else: the
//! authority process publishes one view per Agent, and every admission is
//! decided from the current view in memory once the authority confirms it.
//!
//! * The unit of change is one Agent's lane. Replacing it ends exactly the
//!   connections the new view no longer allows, and the reply is sent after
//!   they have ended.
//! * FRPS asks this process before it serves a proxy or a connection, so a
//!   local connection that did not pass admission here is refused.
//! * Every admission waits for a verification of the current authority that
//!   started after the connection arrived. Without one it is refused. Nothing
//!   is admitted on the strength of an earlier answer.
use crate::{
    async_relay::{self, Mode, Stream},
    client_hello::{server_name, ServerName},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    io::{self, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    os::unix::fs::OpenOptionsExt,
    path::PathBuf,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex, MutexGuard,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream, UnixListener, UnixStream},
    sync::{watch, Notify, Semaphore},
    time::{self, Instant},
};
use tokio_rustls::{
    rustls::{
        pki_types::{pem::PemObject, CertificateDer, ServerName as OriginName},
        ClientConfig, RootCertStore,
    },
    TlsConnector,
};

const MAX_HEAD: usize = 64 * 1024;
const MAX_FRAME: usize = 4 * 1024 * 1024;
const PREAMBLE: Duration = Duration::from_secs(10);
const CONNECT: Duration = Duration::from_secs(5);
const SETTLE: Duration = Duration::from_secs(5);
const VERIFY: Duration = Duration::from_secs(2);
/// Sources a service does not admit get this part of the connection limits.
const STRANGER_SHARE: usize = 20;
const CONTROL_IDLE: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone)]
pub struct Config {
    pub inner_tls: PathBuf,
    pub publisher_uids: Vec<u32>,
    pub frontend_uids: Vec<u32>,
    pub max_connections: usize,
    pub max_per_lane: usize,
    pub access_log: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Serve {
    /// nginx terminates TLS (or serves plain HTTP) and hands over one request.
    Http,
    /// The TLS stream reaches the origin unopened.
    Passthrough,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    net: String,
    /// Admission stops at this time; an admitted connection is not ended by it.
    #[serde(default)]
    until: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Policy {
    /// Only listed sources.
    Whitelist,
    /// Every source except those listed.
    Blacklist,
    Open,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Scheme {
    Http,
    Https,
}

/// A TLS origin is reached with this name and trust only; there is no fallback
/// to the system's public authorities.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Origin {
    tls_name: String,
    trust_pem: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    id: String,
    host: String,
    serve: Serve,
    scheme: Scheme,
    proxy: String,
    port: u16,
    idle: u64,
    policy: Policy,
    #[serde(default)]
    sources: Vec<Source>,
    #[serde(default)]
    origin_host: Option<String>,
    #[serde(default)]
    origin_tls: Option<Origin>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lane {
    owner: String,
    /// Loopback address only this Agent's FRPS listens on.
    address: Ipv4Addr,
    /// TLS name of this Agent's private control connection.
    control_name: String,
    control_port: u16,
    /// Changes when the lane's trust changes; its connections then end.
    identity: String,
    /// Unguessable callback path known to this lane's FRPS only.
    gate: String,
    routes: Vec<Route>,
}

#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Command {
    /// Start a publisher session. Another epoch means the Server's state was
    /// replaced, so nothing published before may remain.
    Begin { epoch: String },
    Publish { lane: String, view: Lane },
    Withdraw { lane: String },
    /// Withdraw every lane that is not listed.
    Sync { lanes: HashSet<String> },
    Status,
    Verified { id: u64, ok: bool },
}

/// IPv4 and IPv6 are never compared with each other: `::/0` says nothing about an IPv4 visitor.
#[derive(Clone, Copy)]
struct Net {
    v4: bool,
    base: u128,
    mask: u128,
}

/// An IPv4 address written as IPv6 (`::ffff:192.0.2.1`) is that IPv4 address.
fn bits(ip: IpAddr) -> (bool, u128) {
    match ip.to_canonical() {
        IpAddr::V4(v) => (true, u32::from(v).into()),
        IpAddr::V6(v) => (false, v.into()),
    }
}

impl Net {
    fn parse(text: &str) -> Option<Self> {
        let (ip, prefix) = match text.split_once('/') {
            Some((ip, p)) => (ip.parse::<IpAddr>().ok()?, Some(p.parse::<u8>().ok()?)),
            None => (text.parse::<IpAddr>().ok()?, None),
        };
        let written = if ip.is_ipv4() { 32 } else { 128 };
        let prefix = prefix.unwrap_or(written);
        if prefix > written {
            return None;
        }
        let (v4, value) = match ip {
            // Shorter than the part that marks it as IPv4: a network of IPv6 addresses.
            IpAddr::V6(v) if prefix < 96 => (false, v.into()),
            _ => bits(ip),
        };
        let width = if v4 { 32 } else { 128 };
        let host_bits = u32::from(written - prefix);
        let mask = if host_bits >= width { 0 } else { (u128::MAX >> (128 - width)) & (u128::MAX << host_bits) };
        Some(Self { v4, base: value & mask, mask })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let (v4, value) = bits(ip);
        self.v4 == v4 && value & self.mask == self.base
    }
}

struct Compiled {
    route: Route,
    sources: Vec<(Net, Option<u64>)>,
    origin: Option<OriginTls>,
}

#[derive(Clone)]
struct OriginTls {
    connector: TlsConnector,
    name: OriginName<'static>,
}

impl OriginTls {
    fn new(origin: &Origin) -> Option<Self> {
        let mut trust = RootCertStore::empty();
        for certificate in CertificateDer::pem_slice_iter(origin.trust_pem.as_bytes()) {
            trust.add(certificate.ok()?).ok()?;
        }
        if trust.is_empty() {
            return None;
        }
        let mut config = ClientConfig::builder().with_root_certificates(trust).with_no_client_auth();
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Some(Self {
            connector: TlsConnector::from(Arc::new(config)),
            name: OriginName::try_from(origin.tls_name.clone()).ok()?,
        })
    }
}

impl Compiled {
    fn allows(&self, ip: IpAddr, admitted: bool) -> bool {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(u64::MAX, |d| d.as_secs());
        let listed = self
            .sources
            .iter()
            .any(|(net, until)| net.contains(ip) && (admitted || until.map_or(true, |t| now < t)));
        match self.route.policy {
            Policy::Whitelist => listed,
            Policy::Blacklist => !listed,
            Policy::Open => true,
        }
    }
}

struct Published {
    view: Lane,
    routes: HashMap<String, Compiled>,
}

#[derive(Clone, PartialEq)]
enum Kind {
    /// The Agent's own tunnel.
    Control,
    /// Visitor TLS on its way to nginx; each request inside is admitted again.
    Outer(String),
    /// The same of a source the service does not admit; it still gets its refusal page.
    Stranger(String),
    /// An admitted visitor connection or request.
    Visitor(String, IpAddr),
}

struct Active {
    lane: String,
    kind: Kind,
    identity: String,
    end: watch::Sender<bool>,
    expected: Option<SocketAddr>,
}

#[derive(Default)]
struct State {
    epoch: Option<String>,
    lanes: HashMap<String, Published>,
    hosts: HashMap<String, (String, String)>,
    controls: HashMap<String, String>,
    gates: HashMap<String, String>,
    /// The local address of a connection to FRPS: lane, proxy and the ticket it belongs to.
    expected: HashMap<SocketAddr, (String, String, u64)>,
    active: HashMap<u64, Active>,
    next: u64,
}

/// Which verification requests the authority has answered.
#[derive(Clone, Copy, Default)]
struct Answered {
    connected: bool,
    confirmed: u64,
    refused: u64,
}

pub struct Router {
    config: Config,
    state: Mutex<State>,
    ended: Notify,
    preamble: Semaphore,
    /// Admissions that asked for a verification so far.
    asked: AtomicU64,
    ask: Notify,
    answered: watch::Sender<Answered>,
    /// The newest publisher connection; an older one stops when this moves.
    publisher: watch::Sender<u64>,
    log: Option<std::sync::mpsc::SyncSender<String>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Unknown,
    Denied,
    Busy,
    Unavailable,
    Unverified,
}

impl Refusal {
    fn reason(self) -> &'static str {
        match self {
            Refusal::Unknown => "SERVICE_NOT_PUBLISHED",
            Refusal::Denied => "SOURCE_NOT_ALLOWED",
            Refusal::Busy => "CONNECTION_LIMIT",
            Refusal::Unavailable => "SERVICE_UNAVAILABLE",
            Refusal::Unverified => "AUTHORIZATION_UNVERIFIED",
        }
    }

    fn response(self) -> &'static [u8] {
        match self {
            Refusal::Unknown => b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 25\r\nConnection: close\r\n\r\nService is not published\n",
            Refusal::Denied => b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 24\r\nConnection: close\r\n\r\nAccess is not permitted\n",
            Refusal::Busy => b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 25\r\nRetry-After: 1\r\nConnection: close\r\n\r\nConnection limit reached\n",
            Refusal::Unverified => b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 33\r\nRetry-After: 5\r\nConnection: close\r\n\r\nAuthorization cannot be verified\n",
            Refusal::Unavailable => b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: 23\r\nConnection: close\r\n\r\nService is unavailable\n",
        }
    }
}

/// Registration of one connection. Dropping it is what "ended" means.
struct Ticket {
    router: Arc<Router>,
    id: u64,
    lane: String,
    address: SocketAddr,
    proxy: String,
    idle: Duration,
    origin_host: Option<String>,
    origin: Option<OriginTls>,
    end: watch::Receiver<bool>,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut state = self.router.lock();
        if let Some(active) = state.active.remove(&self.id) {
            // The port can belong to the next connection already; its entry is not ours to remove.
            if let Some(address) = active.expected {
                if state.expected.get(&address).is_some_and(|(_, _, id)| *id == self.id) {
                    state.expected.remove(&address);
                }
            }
        }
        drop(state);
        self.router.ended.notify_waiters();
    }
}

fn token(text: &str, max: usize) -> bool {
    !text.is_empty()
        && text.len() <= max
        && text.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

fn hostname(text: &str) -> bool {
    token(text, 253) && !text.contains('_') && !text.bytes().any(|b| b.is_ascii_uppercase())
}

fn compile(view: Lane) -> Result<Published, String> {
    if !hostname(&view.control_name) || view.control_port == 0 || !token(&view.gate, 128)
        || view.gate.len() < 32 || !view.address.is_loopback() || view.address == Ipv4Addr::LOCALHOST
        || !token(&view.owner, 128) || !token(&view.identity, 128) || view.routes.len() > 4096
    {
        return Err("invalid lane".into());
    }
    let mut routes = HashMap::new();
    let (mut hosts, mut ports, mut proxies) = (HashSet::new(), HashSet::new(), HashSet::new());
    for route in &view.routes {
        if !token(&route.id, 128) || !hostname(&route.host) || !token(&route.proxy, 128)
            || route.port == 0 || route.port == view.control_port || route.idle == 0
            || route.idle > 86_400
            || route.serve == Serve::Passthrough && (route.scheme != Scheme::Https || route.origin_tls.is_some())
            || route.origin_host.as_deref().is_some_and(|h| h.is_empty() || h.len() > 260
                || !h.bytes().all(|b| b.is_ascii_alphanumeric() || b"-.:[]".contains(&b)))
        {
            return Err(format!("invalid route {}", route.id));
        }
        let mut sources = Vec::with_capacity(route.sources.len());
        for source in &route.sources {
            let net = Net::parse(&source.net).ok_or_else(|| format!("invalid source in route {}", route.id))?;
            sources.push((net, source.until));
        }
        let origin = match &route.origin_tls {
            Some(origin) => Some(OriginTls::new(origin).ok_or_else(|| format!("invalid origin trust in route {}", route.id))?),
            None => None,
        };
        if !hosts.insert(route.host.clone()) || !ports.insert(route.port)
            || !proxies.insert(route.proxy.clone())
            || routes.insert(route.id.clone(), Compiled { route: route.clone(), sources, origin }).is_some()
        {
            return Err(format!("duplicate route {}", route.id));
        }
    }
    Ok(Published { view, routes })
}

impl State {
    fn index(&mut self) {
        self.hosts.clear();
        self.controls.clear();
        self.gates.clear();
        for (name, lane) in &self.lanes {
            self.controls.insert(lane.view.control_name.clone(), name.clone());
            self.gates.insert(lane.view.gate.clone(), name.clone());
            for route in &lane.view.routes {
                self.hosts.insert(route.host.clone(), (name.clone(), route.id.clone()));
            }
        }
    }

    fn collision(&self, name: &str, lane: &Published) -> Option<String> {
        for (other, current) in self.lanes.iter().filter(|(other, _)| other.as_str() != name) {
            if current.view.control_name == lane.view.control_name || current.view.gate == lane.view.gate
                || current.view.address == lane.view.address
                || lane.view.routes.iter().any(|r| r.host == current.view.control_name
                    || self.hosts.get(&r.host).is_some_and(|(owner, _)| owner == other))
                || self.hosts.contains_key(&lane.view.control_name)
            {
                return Some(format!("name or address already belongs to {other}"));
            }
        }
        None
    }

    /// End every connection the current views no longer allow.
    fn fence(&self) -> Vec<u64> {
        self.active
            .iter()
            .filter(|(_, active)| {
                let Some(lane) = self.lanes.get(&active.lane) else { return true };
                if lane.view.identity != active.identity {
                    return true;
                }
                match &active.kind {
                    Kind::Control => false,
                    Kind::Outer(id) | Kind::Stranger(id) => lane.routes.get(id).map_or(true, |r| r.route.serve != Serve::Http),
                    Kind::Visitor(id, ip) => lane.routes.get(id).map_or(true, |r| !r.allows(*ip, true)),
                }
            })
            .map(|(id, active)| {
                let _ = active.end.send(false);
                *id
            })
            .collect()
    }
}

impl Router {
    pub fn new(config: Config) -> Arc<Self> {
        let log = config.access_log.clone().map(access_log);
        Arc::new(Self {
            preamble: Semaphore::new(config.max_connections.max(1)),
            config,
            state: Mutex::new(State::default()),
            ended: Notify::new(),
            asked: AtomicU64::new(0),
            ask: Notify::new(),
            answered: watch::channel(Answered::default()).0,
            publisher: watch::channel(0).0,
            log,
        })
    }

    /// Ask whether the published views are the current authority. The answer
    /// covers this call only if the authority began to look after it was made.
    async fn verified(&self) -> bool {
        let mut answered = self.answered.subscribe();
        let mine = self.asked.fetch_add(1, Ordering::AcqRel) + 1;
        self.ask.notify_one();
        let answer = async {
            loop {
                let now = *answered.borrow_and_update();
                if !now.connected {
                    return false;
                }
                if now.confirmed >= mine {
                    return true;
                }
                if now.refused >= mine || answered.changed().await.is_err() {
                    return false;
                }
            }
        };
        time::timeout(VERIFY * 2, answer).await.unwrap_or(false)
    }

    fn record(&self, host: &str, source: IpAddr, refusal: Option<Refusal>) {
        let Some(log) = &self.log else { return };
        let (owner, service, proxy) = {
            let state = self.lock();
            state.hosts.get(host).and_then(|(lane, id)| {
                let lane = state.lanes.get(lane)?;
                Some((lane.view.owner.clone(), id.clone(), lane.routes.get(id)?.route.proxy.clone()))
            }).unwrap_or_default()
        };
        let line = json!({
            "timestamp": SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |d| d.as_secs_f64()),
            "client_id": owner, "service_id": service, "proxy_name": proxy, "hostname": host,
            "source_ip": source.to_canonical().to_string(),
            "decision": if refusal.is_none() { "ALLOW" } else { "DENY" },
            "reason": refusal.map_or("POLICY_ALLOWED", Refusal::reason),
        });
        // A full queue must not delay visitors; the file is a record, not a gate.
        let _ = log.try_send(line.to_string());
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        // Every update below leaves the maps consistent before it can unwind.
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    async fn settle(&self, ids: Vec<u64>) -> Result<usize, String> {
        let deadline = Instant::now() + SETTLE;
        loop {
            let ended = self.ended.notified();
            tokio::pin!(ended);
            ended.as_mut().enable();
            if !ids.iter().any(|id| self.lock().active.contains_key(id)) {
                return Ok(ids.len());
            }
            if time::timeout_at(deadline, ended).await.is_err() {
                return Err("withdrawn connections did not end in time".into());
            }
        }
    }

    fn apply(&self, command: Command) -> Result<(Vec<u64>, Value), String> {
        let mut state = self.lock();
        if state.epoch.is_none() && !matches!(command, Command::Begin { .. } | Command::Status) {
            return Err("no session".into());
        }
        match command {
            Command::Status => {
                let lanes: HashMap<&String, Value> = state.lanes.iter().map(|(name, lane)| {
                    let count = |f: fn(&Kind) -> bool| state.active.values()
                        .filter(|a| &a.lane == name && f(&a.kind)).count();
                    (name, json!({"routes": lane.routes.len(),
                        "tunnels": count(|k| *k == Kind::Control),
                        "connections": count(|k| matches!(k, Kind::Visitor(..)))}))
                }).collect();
                return Ok((Vec::new(), json!({"epoch": state.epoch, "lanes": lanes})));
            }
            Command::Verified { .. } => return Err("unexpected answer".into()),
            Command::Begin { epoch } => {
                if !token(&epoch, 128) {
                    return Err("invalid epoch".into());
                }
                if state.epoch.as_deref() != Some(&epoch) {
                    state.lanes.clear();
                    state.epoch = Some(epoch);
                }
            }
            Command::Publish { lane, view } => {
                if !token(&lane, 128) {
                    return Err("invalid lane name".into());
                }
                let published = compile(view)?;
                if let Some(reason) = state.collision(&lane, &published) {
                    return Err(reason);
                }
                state.lanes.insert(lane, published);
            }
            Command::Withdraw { lane } => {
                state.lanes.remove(&lane);
            }
            Command::Sync { lanes } => state.lanes.retain(|name, _| lanes.contains(name)),
        }
        state.index();
        Ok((state.fence(), json!({})))
    }

    async fn command(&self, command: Command) -> Value {
        let result = match self.apply(command) {
            Err(reason) => Err(reason),
            Ok((ids, mut reply)) => self.settle(ids).await.map(|ended| {
                reply["ok"] = json!(true);
                reply["ended"] = json!(ended);
                reply
            }),
        };
        result.unwrap_or_else(|reason| json!({"ok": false, "error": reason}))
    }

    fn register(self: &Arc<Self>, state: &mut State, lane: &str, kind: Kind, route: Option<&str>) -> Ticket {
        let (end, watch) = watch::channel(true);
        state.next += 1;
        let id = state.next;
        let published = &state.lanes[lane];
        let identity = published.view.identity.clone();
        let found = route.map(|id| &published.routes[id]);
        let ticket = Ticket {
            router: self.clone(), id, lane: lane.into(), end: watch,
            address: (published.view.address, found.map_or(published.view.control_port, |r| r.route.port)).into(),
            proxy: found.map_or(String::new(), |r| r.route.proxy.clone()),
            idle: found.map_or(CONTROL_IDLE, |r| Duration::from_secs(r.route.idle)),
            origin_host: found.and_then(|r| r.route.origin_host.clone()),
            origin: found.and_then(|r| r.origin.clone()),
        };
        state.active.insert(id, Active { lane: lane.into(), kind, identity, end, expected: None });
        ticket
    }

    /// Visitor TLS and admitted connections have the same limits separately, so
    /// a request is not counted twice. Sources that are not admitted have few
    /// places of their own and never take one of the others. An Agent's own
    /// tunnel is what makes its services reachable and is never refused here.
    fn room(&self, state: &State, lane: &str, kind: &Kind) -> bool {
        let share = if matches!(kind, Kind::Stranger(_)) { STRANGER_SHARE } else { 1 };
        let (mut total, mut own) = (0, 0);
        for active in state.active.values() {
            if std::mem::discriminant(&active.kind) == std::mem::discriminant(kind) {
                total += 1;
                own += usize::from(active.lane == lane);
            }
        }
        total < self.config.max_connections.div_ceil(share) && own < self.config.max_per_lane.div_ceil(share)
    }

    fn admit(self: &Arc<Self>, host: &str, serve: Serve, source: IpAddr, outer: bool) -> Result<Ticket, Refusal> {
        let mut state = self.lock();
        let (lane, id) = state.hosts.get(host).cloned().ok_or(Refusal::Unknown)?;
        let found = &state.lanes[&lane].routes[&id];
        if found.route.serve != serve {
            return Err(Refusal::Unknown);
        }
        let kind = match (outer, found.allows(source, false)) {
            (false, false) => return Err(Refusal::Denied),
            (false, true) => Kind::Visitor(id.clone(), source),
            (true, false) => Kind::Stranger(id.clone()),
            (true, true) => Kind::Outer(id.clone()),
        };
        if !self.room(&state, &lane, &kind) {
            return Err(Refusal::Busy);
        }
        Ok(self.register(&mut state, &lane, kind, Some(&id)))
    }

    fn expect(&self, ticket: &Ticket, local: SocketAddr) -> io::Result<()> {
        let mut state = self.lock();
        let active = state.active.get_mut(&ticket.id).ok_or(io::ErrorKind::ConnectionAborted)?;
        active.expected = Some(local);
        state.expected.insert(local, (ticket.lane.clone(), ticket.proxy.clone(), ticket.id));
        Ok(())
    }

    /// Open the private relay port. FRPS will ask about exactly this socket.
    async fn upstream(&self, ticket: &Ticket) -> io::Result<TcpStream> {
        let socket = TcpSocket::new_v4()?;
        socket.bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        self.expect(ticket, socket.local_addr()?)?;
        let stream = Self::while_allowed(ticket, socket.connect(ticket.address)).await?;
        stream.set_nodelay(true)?;
        Ok(stream)
    }

    /// A step before the relay starts. It ends with the authority, not later.
    async fn while_allowed<T>(ticket: &Ticket, step: impl std::future::Future<Output = io::Result<T>>) -> io::Result<T> {
        let mut end = ticket.end.clone();
        tokio::select! {
            biased;
            _ = end.wait_for(|allowed| !*allowed) => Err(io::ErrorKind::ConnectionAborted.into()),
            done = time::timeout(CONNECT, step) => done?,
        }
    }

    async fn relay<C: Stream, U: Stream>(ticket: Ticket, client: C, upstream: U) {
        let end = ticket.end.clone();
        let idle = ticket.idle;
        // Authority is pushed through `end`; there is nothing to poll.
        async_relay::run_mode(client, upstream, idle, idle, end, Mode::Duplex, || async { true }).await;
        drop(ticket);
    }

    /// Visitor TLS and Agent tunnels, handed over by the public nginx listener.
    async fn tls(self: Arc<Self>, mut client: UnixStream) -> io::Result<()> {
        let preamble = self.preamble.try_acquire().map_err(|_| io::ErrorKind::ConnectionRefused)?;
        let (line, hello, source, name) = time::timeout(PREAMBLE, async {
            let mut buf = Vec::with_capacity(2048);
            let end = loop {
                if let Some(at) = buf.windows(2).position(|w| w == b"\r\n") {
                    break at + 2;
                }
                if buf.len() > 107 || client.read_buf(&mut buf).await? == 0 {
                    return Err(io::Error::from(io::ErrorKind::InvalidData));
                }
            };
            let source = proxy_source(&buf[..end]).ok_or(io::ErrorKind::InvalidData)?;
            let mut hello = buf.split_off(end);
            loop {
                match server_name(&hello) {
                    ServerName::Name(name) => return Ok((buf, hello, source, name)),
                    ServerName::Incomplete if hello.len() < MAX_HEAD => {
                        if client.read_buf(&mut hello).await? == 0 {
                            return Err(io::ErrorKind::UnexpectedEof.into());
                        }
                    }
                    _ => return Err(io::ErrorKind::InvalidData.into()),
                }
            }
        }).await??;
        drop(preamble);
        let (control, passthrough) = {
            let state = self.lock();
            let route = state.hosts.get(&name).and_then(|(lane, id)| state.lanes.get(lane)?.routes.get(id));
            (state.controls.contains_key(&name), route.is_some_and(|r| r.route.serve == Serve::Passthrough))
        };
        if (control || passthrough) && !self.verified().await {
            self.record(&name, source, Some(Refusal::Unverified));
            return Err(io::ErrorKind::ConnectionRefused.into());
        }
        if control {
            let ticket = {
                let mut state = self.lock();
                let lane = state.controls.get(&name).cloned().ok_or(io::ErrorKind::ConnectionRefused)?;
                self.register(&mut state, &lane, Kind::Control, None)
            };
            let mut upstream = Self::while_allowed(&ticket, TcpStream::connect(ticket.address)).await?;
            upstream.set_nodelay(true)?;
            Self::while_allowed(&ticket, upstream.write_all(&hello)).await?;
            Self::relay(ticket, client, upstream).await;
            return Ok(());
        }
        let refused = |_| io::Error::from(io::ErrorKind::ConnectionRefused);
        let admitted = self.admit(&name, Serve::Passthrough, source, false);
        if passthrough {
            self.record(&name, source, admitted.as_ref().err().copied());
        }
        match admitted {
            Ok(ticket) => {
                let mut upstream = self.upstream(&ticket).await?;
                Self::while_allowed(&ticket, upstream.write_all(&hello)).await?;
                Self::relay(ticket, client, upstream).await;
            }
            Err(Refusal::Unknown) => {
                let ticket = self.admit(&name, Serve::Http, source, true);
                if let Err(Refusal::Busy) = ticket {
                    self.record(&name, source, Some(Refusal::Busy));
                }
                let ticket = ticket.map_err(refused)?;
                let mut inner = Self::while_allowed(&ticket, UnixStream::connect(&self.config.inner_tls)).await?;
                Self::while_allowed(&ticket, inner.write_all(&line)).await?;
                Self::while_allowed(&ticket, inner.write_all(&hello)).await?;
                Self::relay(ticket, client, inner).await;
            }
            Err(reason) => return Err(refused(reason)),
        }
        Ok(())
    }

    /// One HTTP request, already parsed and normalized by nginx.
    async fn http(self: Arc<Self>, mut client: UnixStream) -> io::Result<()> {
        let preamble = self.preamble.try_acquire();
        if preamble.is_err() {
            return client.write_all(Refusal::Busy.response()).await;
        }
        let (buf, end) = time::timeout(PREAMBLE, read_head(&mut client)).await??;
        drop(preamble);
        let Some(head) = Head::parse(&buf[..end]) else {
            eprintln!("web relay: a request head of the frontend cannot be read");
            return client.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Type: text/plain\r\nContent-Length: 23\r\nConnection: close\r\n\r\nRequest cannot be read\n").await;
        };
        let admitted = if self.verified().await {
            self.admit(&head.host, Serve::Http, head.source, false)
        } else {
            Err(Refusal::Unverified)
        };
        let ticket = match (admitted, self.scheme(&head.host)) {
            (Ok(_), Some(Scheme::Https)) if !head.secure => {
                let mut reply = format!("HTTP/1.1 308 Permanent Redirect\r\nLocation: https://{}", head.host).into_bytes();
                reply.extend_from_slice(head.target());
                reply.extend_from_slice(b"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                return client.write_all(&reply).await;
            }
            (Ok(_), Some(Scheme::Http)) if head.secure => {
                self.record(&head.host, head.source, Some(Refusal::Unknown));
                return client.write_all(Refusal::Unknown.response()).await;
            }
            (Ok(ticket), _) => ticket,
            (Err(reason), _) => {
                self.record(&head.host, head.source, Some(reason));
                return client.write_all(reason.response()).await;
            }
        };
        let connected = match self.upstream(&ticket).await {
            Ok(stream) => match &ticket.origin {
                Some(origin) => {
                    let step = async { origin.connector.connect(origin.name.clone(), stream).await };
                    Self::while_allowed(&ticket, step).await.map(|s| Err(Box::new(s)))
                }
                None => Ok(Ok(stream)),
            },
            Err(error) => Err(error),
        };
        let Ok(connected) = connected else {
            self.record(&head.host, head.source, Some(Refusal::Unavailable));
            return client.write_all(Refusal::Unavailable.response()).await;
        };
        self.record(&head.host, head.source, None);
        let mut out = head.forward(ticket.origin_host.as_deref());
        out.extend_from_slice(&buf[end..]);
        match connected {
            Ok(mut plain) => {
                Self::while_allowed(&ticket, plain.write_all(&out)).await?;
                Self::relay(ticket, client, plain).await;
            }
            Err(mut origin) => {
                Self::while_allowed(&ticket, async {
                    origin.write_all(&out).await?;
                    origin.flush().await
                }).await?;
                relay_tls(client, *origin, ticket.idle, ticket.end.clone()).await;
                drop(ticket);
            }
        }
        Ok(())
    }

    fn scheme(&self, host: &str) -> Option<Scheme> {
        let state = self.lock();
        let (lane, id) = state.hosts.get(host)?;
        Some(state.lanes.get(lane)?.routes.get(id)?.route.scheme)
    }

    /// FRPS plugin decision. Anything not positively expected is refused.
    fn gate(&self, path: &str, body: &[u8]) -> bool {
        let Ok(request) = serde_json::from_slice::<Value>(body) else { return false };
        let content = &request["content"];
        let mut state = self.lock();
        let Some(name) = state.gates.get(path).cloned() else { return false };
        match request["op"].as_str() {
            Some("Login") => true,
            Some("NewProxy") => state.lanes[&name].view.routes.iter().any(|route| {
                content["proxy_name"] == route.proxy.as_str()
                    && content["remote_port"] == route.port
                    && content["proxy_type"] == "tcp"
            }),
            Some("NewUserConn") => {
                let Some(address) = content["remote_addr"].as_str().and_then(|a| a.parse::<SocketAddr>().ok())
                    else { return false };
                let expected = state.expected.get(&address)
                    .is_some_and(|(lane, proxy, _)| *lane == name && content["proxy_name"] == proxy.as_str());
                expected && state.expected.remove(&address).is_some()
            }
            _ => false,
        }
    }

    async fn gate_connection(self: Arc<Self>, mut client: TcpStream) -> io::Result<()> {
        client.set_nodelay(true)?;
        let mut buf = Vec::new();
        loop {
            let end = loop {
                if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break at + 4;
                }
                if buf.len() > 16 * 1024 || client.read_buf(&mut buf).await? == 0 {
                    return Ok(());
                }
            };
            let text = std::str::from_utf8(&buf[..end]).map_err(|_| io::ErrorKind::InvalidData)?;
            let path = text.split(' ').nth(1).unwrap_or("").split('?').next().unwrap_or("")
                .trim_start_matches('/').to_string();
            let length = text.lines().filter_map(|l| l.split_once(':'))
                .find(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                .and_then(|(_, v)| v.trim().parse::<usize>().ok())
                .filter(|n| *n <= 256 * 1024).ok_or(io::ErrorKind::InvalidData)?;
            while buf.len() < end + length {
                if client.read_buf(&mut buf).await? == 0 {
                    return Ok(());
                }
            }
            let reply: &str = if self.verified().await && self.gate(&path, &buf[end..end + length]) {
                r#"{"reject":false,"unchange":true}"#
            } else {
                r#"{"reject":true,"reject_reason":"not authorized"}"#
            };
            buf.drain(..end + length);
            client.write_all(format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{reply}", reply.len()
            ).as_bytes()).await?;
        }
    }

    /// The authority's one connection: it publishes views and answers whether
    /// they are current. A newer connection replaces it, its loss or silence
    /// leaves nothing to admit by, and admitted connections are not affected.
    async fn publisher(self: Arc<Self>, client: UnixStream) {
        let mut session = self.publisher.subscribe();
        let mut mine = 0;
        self.publisher.send_modify(|current| {
            *current += 1;
            mine = *current;
        });
        session.mark_unchanged();
        let refuse = |router: &Self| router.answered.send_modify(|a| {
            a.connected = false;
            a.refused = router.asked.load(Ordering::Acquire);
        });
        refuse(&self);
        let result = tokio::select! {
            _ = session.changed() => return,
            result = self.converse(client) => result,
        };
        if let Err(error) = result {
            eprintln!("authority connection ended: {error}");
        }
        if *self.publisher.borrow() == mine {
            refuse(&self);
        }
    }

    async fn converse(&self, mut client: UnixStream) -> io::Result<()> {
        let mut buf = Vec::new();
        let mut question: Option<(u64, u64, Instant)> = None;
        let (mut number, mut sent) = (0u64, 0u64);
        loop {
            while let Some(at) = buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = buf.drain(..=at).collect();
                let reply = match serde_json::from_slice::<Command>(&line) {
                    Err(error) => json!({"ok": false, "error": format!("invalid command: {error}")}),
                    Ok(Command::Verified { id, ok }) => {
                        let Some((_, upto, _)) = question.take().filter(|(n, _, _)| *n == id) else {
                            return Err(io::Error::new(io::ErrorKind::InvalidData, "answer to another question"));
                        };
                        self.answered.send_modify(|a| if ok { a.confirmed = upto } else { a.refused = upto });
                        continue;
                    }
                    // Views are complete once the authority says so; until then
                    // there is nothing to verify against.
                    Ok(Command::Sync { lanes }) => {
                        let reply = self.command(Command::Sync { lanes }).await;
                        // Whoever asked before this was already refused.
                        sent = self.asked.load(Ordering::Acquire);
                        self.answered.send_modify(|a| a.connected = true);
                        reply
                    }
                    Ok(command) => self.command(command).await,
                };
                client.write_all(format!("{reply}\n").as_bytes()).await?;
            }
            if buf.len() > MAX_FRAME {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let asked = self.asked.load(Ordering::Acquire);
            if question.is_none() && asked > sent && self.answered.borrow().connected {
                number += 1;
                sent = asked;
                question = Some((number, asked, Instant::now() + VERIFY));
                client.write_all(format!("{{\"verify\":{number}}}\n").as_bytes()).await?;
            }
            let deadline = question.map(|(_, _, at)| at);
            tokio::select! {
                read = client.read_buf(&mut buf) => if read? == 0 { return Ok(()) },
                _ = self.ask.notified(), if question.is_none() => {}
                _ = async { time::sleep_until(deadline.unwrap_or_else(Instant::now)).await }, if deadline.is_some() => {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "no answer to a verification"));
                }
            }
        }
    }

    /// Serve until `stop`. Listeners are owned by the caller's service manager
    /// so that they outlive one process.
    pub async fn serve(self: Arc<Self>, tls: UnixListener, http: UnixListener, control: UnixListener,
                       gate: TcpListener, mut stop: watch::Receiver<bool>) {
        let trusted = |stream: &UnixStream, uids: &[u32]| {
            stream.peer_cred().is_ok_and(|peer| uids.contains(&peer.uid()))
        };
        loop {
            let accepted = tokio::select! {
                _ = stop.changed() => return,
                result = tls.accept() => result.map(|(stream, _)| {
                    if trusted(&stream, &self.config.frontend_uids) {
                        tokio::spawn(self.clone().tls(stream));
                    }
                }),
                result = http.accept() => result.map(|(stream, _)| {
                    if trusted(&stream, &self.config.frontend_uids) {
                        tokio::spawn(self.clone().http(stream));
                    }
                }),
                result = control.accept() => result.map(|(stream, _)| {
                    if trusted(&stream, &self.config.publisher_uids) {
                        tokio::spawn(self.clone().publisher(stream));
                    }
                }),
                result = gate.accept() => result.map(|(stream, _)| {
                    tokio::spawn(self.clone().gate_connection(stream));
                }),
            };
            if accepted.is_err() {
                // Out of descriptors: let connections end instead of spinning.
                time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
}

fn proxy_source(line: &[u8]) -> Option<IpAddr> {
    let mut parts = std::str::from_utf8(line).ok()?.trim_end().split(' ');
    match (parts.next()?, parts.next()?) {
        ("PROXY", "TCP4" | "TCP6") => parts.next()?.parse().ok(),
        _ => None,
    }
}

async fn read_head(client: &mut UnixStream) -> io::Result<(Vec<u8>, usize)> {
    let mut buf = Vec::with_capacity(4096);
    let mut from = 0;
    loop {
        if let Some(at) = buf[from..].windows(4).position(|w| w == b"\r\n\r\n") {
            return Ok((buf, from + at + 4));
        }
        from = buf.len().saturating_sub(3);
        if buf.len() > MAX_HEAD || client.read_buf(&mut buf).await? == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
    }
}

/// The bytes of a request stay as the visitor sent them: a path or a field in an older
/// encoding is valid HTTP. Only what the relay itself reads has to be text.
struct Head<'a> {
    request: &'a [u8],
    fields: Vec<(&'a [u8], &'a [u8])>,
    host: String,
    source: IpAddr,
    secure: bool,
}

impl<'a> Head<'a> {
    fn target(&self) -> &[u8] {
        self.request.split(|b| *b == b' ').nth(1).filter(|t| t.starts_with(b"/")).unwrap_or(b"/")
    }

    fn parse(head: &'a [u8]) -> Option<Self> {
        let (mut rest, mut lines) = (head, Vec::new());
        while let Some(at) = rest.windows(2).position(|w| w == b"\r\n") {
            if at > 0 {
                lines.push(&rest[..at]);
            }
            rest = &rest[at + 2..];
        }
        let (request, lines) = lines.split_first()?;
        let (mut host, mut source, mut secure, mut fields) = (None, None, None, Vec::new());
        for line in lines {
            let at = line.iter().position(|b| *b == b':')?;
            let (name, mut value) = (&line[..at], &line[at + 1..]);
            // <[u8]>::trim_ascii needs a newer compiler than the pinned one.
            while let [b' ' | b'\t', rest @ ..] | [rest @ .., b' ' | b'\t'] = value {
                value = rest;
            }
            if name.is_empty() || !name.iter().all(u8::is_ascii_graphic) {
                return None;
            }
            let text = || std::str::from_utf8(value).ok().filter(|v| v.is_ascii());
            if name.eq_ignore_ascii_case(b"x-drlink-source") {
                if source.replace(text()?.parse::<IpAddr>().ok()?).is_some() {
                    return None;
                }
                continue;
            }
            if name.eq_ignore_ascii_case(b"x-drlink-scheme") {
                if secure.replace(match text()? { "https" => true, "http" => false, _ => return None }).is_some() {
                    return None;
                }
                continue;
            }
            if name.eq_ignore_ascii_case(b"host") && host.replace(text()?.to_ascii_lowercase()).is_some() {
                return None;
            }
            fields.push((name, value));
        }
        let mut host = host?;
        if let Some((name, port)) = host.rsplit_once(':') {
            port.parse::<u16>().ok()?;
            host = name.to_string();
        }
        Some(Self { request, fields, host, source: source?, secure: secure? })
    }

    fn forward(&self, origin_host: Option<&str>) -> Vec<u8> {
        let mut out = Vec::with_capacity(1024);
        out.extend_from_slice(self.request);
        for (name, value) in &self.fields {
            let value = match origin_host {
                Some(host) if name.eq_ignore_ascii_case(b"host") => host.as_bytes(),
                _ => value,
            };
            out.extend_from_slice(b"\r\n");
            out.extend_from_slice(name);
            out.extend_from_slice(b": ");
            out.extend_from_slice(value);
        }
        out.extend_from_slice(b"\r\n\r\n");
        out
    }
}

/// Relay one admitted request to a TLS origin.
async fn relay_tls<U>(client: UnixStream, origin: U, idle: Duration, mut end: watch::Receiver<bool>)
where
    U: AsyncRead + AsyncWrite + Send,
{
    async fn pump<R: AsyncRead + Unpin, W: AsyncWrite + Unpin>(mut from: R, mut to: W, used: &watch::Sender<Instant>) -> io::Result<()> {
        let mut buf = vec![0u8; 32 * 1024];
        loop {
            let n = from.read(&mut buf).await?;
            if n == 0 {
                return to.shutdown().await;
            }
            to.write_all(&buf[..n]).await?;
            to.flush().await?;
            used.send_replace(Instant::now());
        }
    }
    let used = watch::channel(Instant::now()).0;
    let (client_read, client_write) = tokio::io::split(client);
    let (origin_read, origin_write) = tokio::io::split(origin);
    let quiet = async {
        loop {
            let until = *used.borrow() + idle;
            if Instant::now() >= until {
                return;
            }
            time::sleep_until(until).await;
        }
    };
    tokio::select! {
        biased;
        _ = end.wait_for(|allowed| !*allowed) => {}
        _ = quiet => {}
        // The response decides the exchange: once it is complete, an unread
        // request body no longer matters.
        _ = async {
            let up = pump(client_read, origin_write, &used);
            let down = pump(origin_read, client_write, &used);
            tokio::pin!(up, down);
            tokio::select! {
                _ = &mut down => {}
                result = &mut up => if result.is_ok() { let _ = (&mut down).await; },
            }
        } => {}
    }
}

fn access_log(path: PathBuf) -> std::sync::mpsc::SyncSender<String> {
    const LIMIT: u64 = 5 * 1024 * 1024;
    let (sender, receiver) = std::sync::mpsc::sync_channel::<String>(4096);
    std::thread::spawn(move || {
        let open = || std::fs::OpenOptions::new().create(true).append(true).mode(0o640).open(&path);
        let mut file = open().ok();
        for line in receiver {
            if file.as_ref().and_then(|f| f.metadata().ok()).is_some_and(|m| m.len() >= LIMIT) {
                for n in (1..5).rev() {
                    let _ = std::fs::rename(path.with_extension(format!("jsonl.{n}")), path.with_extension(format!("jsonl.{}", n + 1)));
                }
                let _ = std::fs::rename(&path, path.with_extension("jsonl.1"));
                file = open().ok();
            }
            if file.as_mut().map_or(true, |f| writeln!(f, "{line}").is_err()) {
                file = open().ok();
            }
        }
    });
    sender
}

#[cfg(test)]
#[path = "router_tests.rs"]
mod tests;
