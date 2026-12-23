//! Public web relay service. It runs without privileges: its listeners come from
//! the service manager and it never opens the control database.
#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use drlink_egress::router::{Config, Router};
    use std::{
        collections::HashMap,
        os::fd::{FromRawFd, OwnedFd},
        path::PathBuf,
        time::Duration,
    };
    use tokio::{
        signal::unix::{signal, SignalKind},
        sync::watch,
    };

    let mut options: HashMap<String, String> = HashMap::new();
    let mut args = std::env::args().skip(1);
    while let Some(name) = args.next() {
        let name = name.strip_prefix("--").ok_or("unexpected argument")?.to_string();
        let value = args.next().ok_or("missing argument value")?;
        if options.insert(name, value).is_some() {
            return Err("repeated argument".into());
        }
    }
    let mut take = |name: &str| options.remove(name).ok_or(format!("missing --{name}"));
    let uids = |text: String| text.split(',').map(str::parse::<u32>).collect::<Result<Vec<_>, _>>();
    let config = Config {
        inner_tls: PathBuf::from(take("inner-tls")?),
        publisher_uids: uids(take("publisher-uids")?)?,
        frontend_uids: uids(take("frontend-uids")?)?,
        max_connections: take("max-connections")?.parse()?,
        max_per_lane: take("max-per-agent")?.parse()?,
        max_silence: Duration::from_secs(take("max-silence")?.parse()?),
    };
    if !options.is_empty() || config.max_connections == 0 || config.max_per_lane == 0 {
        return Err("invalid relay configuration".into());
    }
    if std::env::var("LISTEN_PID").ok().and_then(|v| v.parse::<u32>().ok()) != Some(std::process::id()) {
        return Err("listeners must be passed by the service manager".into());
    }
    let count: i32 = std::env::var("LISTEN_FDS")?.parse()?;
    let names = std::env::var("LISTEN_FDNAMES")?;
    let mut listeners: HashMap<String, OwnedFd> = names.split(':').map(str::to_string)
        // Safety: the service manager passed these descriptors to this process
        // alone; each is taken exactly once, before any other file is opened.
        .zip((3..3 + count).map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })).collect();
    let mut listener = |name: &str| listeners.remove(name).ok_or(format!("missing listener {name}"));
    let unix = |fd: OwnedFd| {
        let socket = std::os::unix::net::UnixListener::from(fd);
        socket.set_nonblocking(true).map(|()| socket)
    };
    let (tls, http, control) = (unix(listener("tls")?)?, unix(listener("http")?)?, unix(listener("control")?)?);
    let gate = std::net::TcpListener::from(listener("gate")?);
    if !gate.local_addr()?.ip().is_loopback() {
        return Err("the FRPS decision listener must be loopback only".into());
    }
    gate.set_nonblocking(true)?;
    let threads = std::thread::available_parallelism().map_or(1, |n| n.get()).clamp(1, 4);
    tokio::runtime::Builder::new_multi_thread().worker_threads(threads).enable_all().build()?.block_on(async move {
        let (tx, rx) = watch::channel(false);
        let (mut term, mut int) = (signal(SignalKind::terminate())?, signal(SignalKind::interrupt())?);
        tokio::spawn(async move {
            tokio::select! { _ = term.recv() => {}, _ = int.recv() => {} }
            let _ = tx.send(true);
        });
        Router::new(config).serve(
            tokio::net::UnixListener::from_std(tls)?,
            tokio::net::UnixListener::from_std(http)?,
            tokio::net::UnixListener::from_std(control)?,
            tokio::net::TcpListener::from_std(gate)?,
            rx,
        ).await;
        Ok(())
    })
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("drlink-relay requires Linux");
    std::process::exit(2);
}
