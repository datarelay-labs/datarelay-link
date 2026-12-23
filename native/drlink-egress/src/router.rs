//! Public web data plane. It holds visitor connections and nothing else: the
//! management process publishes one view per Agent, and every admission is
//! decided from the current view in memory.
//!
//! * The unit of change is one Agent's lane. Replacing it ends exactly the
//!   connections the new view no longer allows, and the reply is sent after
//!   they have ended.
//! * FRPS asks this process before it serves a proxy or a connection, so a
//!   local connection that did not pass admission here is refused.
//! * Nothing is admitted before a view is published, after the publisher has
//!   been silent for too long, or from a view of another Server epoch.
use crate::{
    async_relay::{self, Mode, Stream},
    client_hello::{server_name, ServerName},
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{HashMap, HashSet},
    io,
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::PathBuf,
    sync::{Arc, Mutex, MutexGuard},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpSocket, TcpStream, UnixListener, UnixStream},
    sync::{watch, Notify, Semaphore},
    time::{self, Instant},
};

const MAX_HEAD: usize = 64 * 1024;
const MAX_FRAME: usize = 4 * 1024 * 1024;
const PREAMBLE: Duration = Duration::from_secs(10);
const CONNECT: Duration = Duration::from_secs(5);
const SETTLE: Duration = Duration::from_secs(5);
const CONTROL_IDLE: Duration = Duration::from_secs(3600);

#[derive(Debug, Clone)]
pub struct Config {
    pub inner_tls: PathBuf,
    pub publisher_uids: Vec<u32>,
    pub frontend_uids: Vec<u32>,
    pub max_connections: usize,
    pub max_per_lane: usize,
    pub max_silence: Duration,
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

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Route {
    id: String,
    host: String,
    serve: Serve,
    proxy: String,
    port: u16,
    idle: u64,
    policy: Policy,
    #[serde(default)]
    sources: Vec<Source>,
    #[serde(default)]
    origin_host: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lane {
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
    Begin { epoch: String },
    Publish { epoch: String, lane: String, sequence: u64, view: Lane },
    Withdraw { epoch: String, lane: String, sequence: u64 },
    Sync { epoch: String, lanes: HashMap<String, u64> },
    Alive { epoch: String },
    Status,
}

#[derive(Clone, Copy)]
struct Net {
    base: u128,
    prefix: u8,
}

fn bits(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v) => u128::from(v.to_ipv6_mapped()),
        IpAddr::V6(v) => u128::from(v),
    }
}

impl Net {
    fn parse(text: &str) -> Option<Self> {
        let (ip, prefix) = match text.split_once('/') {
            Some((ip, p)) => (ip.parse::<IpAddr>().ok()?, Some(p.parse::<u8>().ok()?)),
            None => (text.parse::<IpAddr>().ok()?, None),
        };
        let (width, shift) = if ip.is_ipv4() { (32, 96) } else { (128, 0) };
        let prefix = prefix.unwrap_or(width);
        if prefix > width {
            return None;
        }
        let prefix = prefix + shift;
        let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix as u32) };
        Some(Self { base: bits(ip) & mask, prefix })
    }

    fn contains(&self, ip: IpAddr) -> bool {
        let mask = if self.prefix == 0 { 0 } else { u128::MAX << (128 - self.prefix as u32) };
        bits(ip) & mask == self.base
    }
}

struct Compiled {
    route: Route,
    sources: Vec<(Net, Option<u64>)>,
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
    sequence: u64,
    routes: HashMap<String, Compiled>,
}

#[derive(Clone, PartialEq)]
enum Kind {
    /// The Agent's own tunnel.
    Control,
    /// Visitor TLS on its way to nginx; each request inside is admitted again.
    Outer(String),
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
    /// Highest sequence seen, kept after withdrawal so nothing older returns.
    seen: HashMap<String, u64>,
    hosts: HashMap<String, (String, String)>,
    controls: HashMap<String, String>,
    gates: HashMap<String, String>,
    expected: HashMap<SocketAddr, (String, String)>,
    active: HashMap<u64, Active>,
    next: u64,
    alive: Option<Instant>,
}

pub struct Router {
    config: Config,
    state: Mutex<State>,
    ended: Notify,
    preamble: Semaphore,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Refusal {
    Unknown,
    Denied,
    Busy,
    Unavailable,
}

impl Refusal {
    fn response(self) -> &'static [u8] {
        match self {
            Refusal::Unknown => b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 25\r\nConnection: close\r\n\r\nService is not published\n",
            Refusal::Denied => b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 24\r\nConnection: close\r\n\r\nAccess is not permitted\n",
            Refusal::Busy => b"HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/plain\r\nContent-Length: 25\r\nRetry-After: 1\r\nConnection: close\r\n\r\nConnection limit reached\n",
            Refusal::Unavailable => b"HTTP/1.1 502 Bad Gateway\r\nContent-Type: text/plain\r\nContent-Length: 23\r\nConnection: close\r\n\r\nService is unavailable\n",
        }
    }
}

/// Registration of one connection. Dropping it is what "ended" means.
struct Ticket {
    router: Arc<Router>,
    id: u64,
    lane: String,
    port: u16,
    proxy: String,
    idle: Duration,
    origin_host: Option<String>,
    end: watch::Receiver<bool>,
}

impl Drop for Ticket {
    fn drop(&mut self) {
        let mut state = self.router.lock();
        if let Some(active) = state.active.remove(&self.id) {
            if let Some(address) = active.expected {
                state.expected.remove(&address);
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

fn compile(view: Lane, sequence: u64) -> Result<Published, String> {
    if !hostname(&view.control_name) || view.control_port == 0 || !token(&view.gate, 128)
        || view.gate.len() < 32 || !token(&view.identity, 128) || view.routes.len() > 4096
    {
        return Err("invalid lane".into());
    }
    let mut routes = HashMap::new();
    let (mut hosts, mut ports, mut proxies) = (HashSet::new(), HashSet::new(), HashSet::new());
    for route in &view.routes {
        if !token(&route.id, 128) || !hostname(&route.host) || !token(&route.proxy, 128)
            || route.port == 0 || route.port == view.control_port || route.idle == 0
            || route.idle > 86_400 || route.origin_host.as_deref().is_some_and(|h| !hostname(h))
        {
            return Err(format!("invalid route {}", route.id));
        }
        let mut sources = Vec::with_capacity(route.sources.len());
        for source in &route.sources {
            let net = Net::parse(&source.net).ok_or_else(|| format!("invalid source in route {}", route.id))?;
            sources.push((net, source.until));
        }
        if !hosts.insert(route.host.clone()) || !ports.insert(route.port)
            || !proxies.insert(route.proxy.clone())
            || routes.insert(route.id.clone(), Compiled { route: route.clone(), sources }).is_some()
        {
            return Err(format!("duplicate route {}", route.id));
        }
    }
    Ok(Published { view, sequence, routes })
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
            let ports: HashSet<u16> = current.view.routes.iter().map(|r| r.port)
                .chain([current.view.control_port]).collect();
            if current.view.control_name == lane.view.control_name || current.view.gate == lane.view.gate
                || ports.contains(&lane.view.control_port)
                || lane.view.routes.iter().any(|r| ports.contains(&r.port)
                    || r.host == current.view.control_name
                    || self.hosts.get(&r.host).is_some_and(|(owner, _)| owner == other))
                || self.hosts.contains_key(&lane.view.control_name)
            {
                return Some(format!("name or port already belongs to {other}"));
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
                    Kind::Outer(id) => lane.routes.get(id).map_or(true, |r| r.route.serve != Serve::Http),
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
        Arc::new(Self {
            preamble: Semaphore::new(config.max_connections.max(1)),
            config,
            state: Mutex::new(State::default()),
            ended: Notify::new(),
        })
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
        let known = |state: &State, epoch: &str| {
            if state.epoch.as_deref() == Some(epoch) { Ok(()) } else { Err("epoch is not current".to_string()) }
        };
        let mut extra = json!({});
        match command {
            Command::Status => {
                let now = Instant::now();
                let lanes: HashMap<&String, Value> = state.lanes.iter().map(|(name, lane)| {
                    let count = |f: fn(&Kind) -> bool| state.active.values()
                        .filter(|a| &a.lane == name && f(&a.kind)).count();
                    (name, json!({"sequence": lane.sequence, "routes": lane.routes.len(),
                        "tunnels": count(|k| *k == Kind::Control),
                        "connections": count(|k| matches!(k, Kind::Visitor(..)))}))
                }).collect();
                return Ok((Vec::new(), json!({"epoch": state.epoch, "lanes": lanes,
                    "silence": state.alive.map(|t| now.saturating_duration_since(t).as_secs())})));
            }
            Command::Begin { epoch } => {
                if !token(&epoch, 128) {
                    return Err("invalid epoch".into());
                }
                if state.epoch.as_deref() != Some(&epoch) {
                    state.lanes.clear();
                    state.seen.clear();
                    state.epoch = Some(epoch);
                }
            }
            Command::Alive { epoch } => known(&state, &epoch)?,
            Command::Publish { epoch, lane, sequence, view } => {
                known(&state, &epoch)?;
                if !token(&lane, 128) {
                    return Err("invalid lane name".into());
                }
                let seen = state.seen.get(&lane).copied().unwrap_or(0);
                let same = state.lanes.get(&lane).is_some_and(|p| p.sequence == sequence && p.view == view);
                if sequence < seen || sequence == seen && !same {
                    return Err("lane view is older than the current one".into());
                }
                let published = compile(view, sequence)?;
                if let Some(reason) = state.collision(&lane, &published) {
                    return Err(reason);
                }
                state.seen.insert(lane.clone(), sequence);
                state.lanes.insert(lane, published);
            }
            Command::Withdraw { epoch, lane, sequence } => {
                known(&state, &epoch)?;
                if sequence < state.seen.get(&lane).copied().unwrap_or(0) {
                    return Err("withdrawal is older than the current view".into());
                }
                state.seen.insert(lane.clone(), sequence);
                state.lanes.remove(&lane);
            }
            Command::Sync { epoch, lanes } => {
                known(&state, &epoch)?;
                state.lanes.retain(|name, _| lanes.contains_key(name));
                let missing: Vec<&String> = lanes.iter()
                    .filter(|(name, seq)| state.lanes.get(*name).map_or(true, |p| p.sequence != **seq))
                    .map(|(name, _)| name).collect();
                extra = json!({"missing": missing});
            }
        }
        state.alive = Some(Instant::now());
        state.index();
        Ok((state.fence(), extra))
    }

    async fn command(&self, line: &[u8]) -> Value {
        let result = match serde_json::from_slice::<Command>(line) {
            Err(error) => Err(format!("invalid command: {error}")),
            Ok(command) => match self.apply(command) {
                Err(reason) => Err(reason),
                Ok((ids, mut extra)) => self.settle(ids).await.map(|ended| {
                    extra["ok"] = json!(true);
                    extra["ended"] = json!(ended);
                    extra
                }),
            },
        };
        result.unwrap_or_else(|reason| json!({"ok": false, "error": reason}))
    }

    fn register(self: &Arc<Self>, state: &mut State, lane: &str, kind: Kind, port: u16, proxy: &str,
                idle: Duration, origin_host: Option<String>) -> Ticket {
        let (end, watch) = watch::channel(true);
        state.next += 1;
        let id = state.next;
        let identity = state.lanes[lane].view.identity.clone();
        state.active.insert(id, Active { lane: lane.into(), kind, identity, end, expected: None });
        Ticket { router: self.clone(), id, lane: lane.into(), port, proxy: proxy.into(), idle, origin_host, end: watch }
    }

    fn fresh(&self, state: &State) -> bool {
        state.alive.is_some_and(|at| at.elapsed() <= self.config.max_silence)
    }

    /// Visitor TLS and admitted connections have the same limits separately, so
    /// a request is not counted twice. An Agent's own tunnel is what makes its
    /// services reachable and is never refused here.
    fn room(&self, state: &State, lane: &str, outer: bool) -> bool {
        let (mut total, mut own) = (0, 0);
        for active in state.active.values() {
            if active.kind != Kind::Control && matches!(active.kind, Kind::Outer(_)) == outer {
                total += 1;
                own += usize::from(active.lane == lane);
            }
        }
        total < self.config.max_connections && own < self.config.max_per_lane
    }

    fn admit(self: &Arc<Self>, host: &str, serve: Serve, source: IpAddr, outer: bool) -> Result<Ticket, Refusal> {
        let mut state = self.lock();
        let (lane, id) = state.hosts.get(host).cloned().ok_or(Refusal::Unknown)?;
        if !self.fresh(&state) {
            return Err(Refusal::Unavailable);
        }
        let found = &state.lanes[&lane].routes[&id];
        if found.route.serve != serve {
            return Err(Refusal::Unknown);
        }
        if !outer && !found.allows(source, false) {
            return Err(Refusal::Denied);
        }
        let (port, proxy) = (found.route.port, found.route.proxy.clone());
        let (idle, origin) = (Duration::from_secs(found.route.idle), found.route.origin_host.clone());
        if !self.room(&state, &lane, outer) {
            return Err(Refusal::Busy);
        }
        let kind = if outer { Kind::Outer(id) } else { Kind::Visitor(id, source) };
        Ok(self.register(&mut state, &lane, kind, port, &proxy, idle, origin))
    }

    /// Open the private relay port. FRPS will ask about exactly this socket.
    async fn upstream(&self, ticket: &Ticket) -> io::Result<TcpStream> {
        let socket = TcpSocket::new_v4()?;
        socket.bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
        let local = socket.local_addr()?;
        {
            let mut state = self.lock();
            let active = state.active.get_mut(&ticket.id).ok_or(io::ErrorKind::ConnectionAborted)?;
            active.expected = Some(local);
            state.expected.insert(local, (ticket.lane.clone(), ticket.proxy.clone()));
        }
        let stream = Self::while_allowed(ticket, socket.connect(SocketAddr::from((Ipv4Addr::LOCALHOST, ticket.port)))).await?;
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
        let control = {
            let mut state = self.lock();
            match state.controls.get(&name).cloned() {
                Some(lane) => {
                    let port = state.lanes[&lane].view.control_port;
                    Some(self.register(&mut state, &lane, Kind::Control, port, "", CONTROL_IDLE, None))
                }
                None => None,
            }
        };
        if let Some(ticket) = control {
            let mut upstream = Self::while_allowed(&ticket, TcpStream::connect((Ipv4Addr::LOCALHOST, ticket.port))).await?;
            upstream.set_nodelay(true)?;
            Self::while_allowed(&ticket, upstream.write_all(&hello)).await?;
            Self::relay(ticket, client, upstream).await;
            return Ok(());
        }
        let refused = |_| io::Error::from(io::ErrorKind::ConnectionRefused);
        match self.admit(&name, Serve::Passthrough, source, false) {
            Ok(ticket) => {
                let mut upstream = self.upstream(&ticket).await?;
                Self::while_allowed(&ticket, upstream.write_all(&hello)).await?;
                Self::relay(ticket, client, upstream).await;
            }
            Err(Refusal::Unknown) => {
                let ticket = self.admit(&name, Serve::Http, source, true).map_err(refused)?;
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
            return Err(io::ErrorKind::InvalidData.into());
        };
        let ticket = match self.admit(&head.host, Serve::Http, head.source, false) {
            Ok(ticket) => ticket,
            Err(reason) => return client.write_all(reason.response()).await,
        };
        let mut upstream = match self.upstream(&ticket).await {
            Ok(stream) => stream,
            Err(_) => return client.write_all(Refusal::Unavailable.response()).await,
        };
        let mut out = head.forward(ticket.origin_host.as_deref());
        out.extend_from_slice(&buf[end..]);
        Self::while_allowed(&ticket, upstream.write_all(&out)).await?;
        Self::relay(ticket, client, upstream).await;
        Ok(())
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
                    .is_some_and(|(lane, proxy)| *lane == name && content["proxy_name"] == proxy.as_str());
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
            let reply: &str = if self.gate(&path, &buf[end..end + length]) {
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

    async fn publisher(self: Arc<Self>, mut client: UnixStream) -> io::Result<()> {
        let mut buf = Vec::new();
        loop {
            while let Some(at) = buf.iter().position(|b| *b == b'\n') {
                let line: Vec<u8> = buf.drain(..=at).collect();
                let mut reply = self.command(&line).await.to_string();
                reply.push('\n');
                client.write_all(reply.as_bytes()).await?;
            }
            if buf.len() > MAX_FRAME || client.read_buf(&mut buf).await? == 0 {
                return Ok(());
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

struct Head<'a> {
    request: &'a str,
    fields: Vec<(&'a str, &'a str)>,
    host: String,
    source: IpAddr,
}

impl<'a> Head<'a> {
    fn parse(head: &'a [u8]) -> Option<Self> {
        let mut lines = std::str::from_utf8(head).ok()?.trim_end_matches("\r\n").split("\r\n");
        let request = lines.next()?;
        let (mut host, mut source, mut fields) = (None, None, Vec::new());
        for line in lines {
            let (name, value) = line.split_once(':')?;
            let value = value.trim();
            if name.is_empty() || name.contains([' ', '\t']) {
                return None;
            }
            if name.eq_ignore_ascii_case("x-drlink-source") {
                if source.replace(value.parse::<IpAddr>().ok()?).is_some() {
                    return None;
                }
                continue;
            }
            if name.eq_ignore_ascii_case("host") && host.replace(value.to_ascii_lowercase()).is_some() {
                return None;
            }
            fields.push((name, value));
        }
        let mut host = host?;
        if let Some((name, port)) = host.rsplit_once(':') {
            port.parse::<u16>().ok()?;
            host = name.to_string();
        }
        Some(Self { request, fields, host, source: source? })
    }

    fn forward(&self, origin_host: Option<&str>) -> Vec<u8> {
        let mut out = String::with_capacity(1024);
        out.push_str(self.request);
        for (name, value) in &self.fields {
            let value = match origin_host {
                Some(host) if name.eq_ignore_ascii_case("host") => host,
                _ => value,
            };
            out.push_str("\r\n");
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
        }
        out.push_str("\r\n\r\n");
        out.into_bytes()
    }
}

#[cfg(test)]
#[path = "router_tests.rs"]
mod tests;
