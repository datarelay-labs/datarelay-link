//! Public web relay service. It runs without privileges: its listeners come from
//! the service manager and it never opens the control database.
#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    use drlink_egress::router::{Config, Router};
    use std::{
        collections::HashMap,
        os::fd::{FromRawFd, OwnedFd},
        path::PathBuf,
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
    let uids = |text: String| text.split(',').map(str::parse::<u32>).collect::<Result<Vec<_>, _>>();
    let mut limit = |name: &str, default: usize| options.remove(name).map_or(Ok(default), |v| v.parse());
    let (max_connections, max_per_lane) = (limit("max-connections", 20_000)?, limit("max-per-agent", 5_000)?);
    let mut take = |name: &str| options.remove(name).ok_or(format!("missing --{name}"));
    let config = Config {
        inner_tls: PathBuf::from(take("inner-tls")?),
        publisher_uids: uids(take("publisher-uids")?)?,
        frontend_uids: uids(take("frontend-uids")?)?,
        max_connections,
        max_per_lane,
        access_log: Some(PathBuf::from(take("access-log")?)),
    };
    if !options.is_empty() || config.max_connections == 0 || config.max_per_lane == 0 {
        return Err("invalid relay configuration".into());
    }
    if std::env::var("LISTEN_PID").ok().and_then(|v| v.parse::<u32>().ok()) != Some(std::process::id()) {
        return Err("listeners must be passed by the service manager".into());
    }
    let count: i32 = std::env::var("LISTEN_FDS")?.parse()?;
    // One socket unit gives all its descriptors the same name, so each listener
    // is known by the address it is bound to.
    let (mut paths, mut gates) = (HashMap::new(), Vec::new());
    for fd in 3..3 + count {
        // Safety: the service manager passed these descriptors to this process
        // alone; each is taken exactly once, before any other file is opened.
        let socket = std::os::unix::net::UnixListener::from(unsafe { OwnedFd::from_raw_fd(fd) });
        match socket.local_addr().ok().and_then(|a| Some(a.as_pathname()?.file_name()?.to_str()?.to_string())) {
            Some(name) => { paths.insert(name, socket); }
            None => gates.push(std::net::TcpListener::from(OwnedFd::from(socket))),
        }
    }
    let mut unix = |name: &str| {
        let socket = paths.remove(name).ok_or(std::io::Error::other(format!("missing listener {name}")))?;
        socket.set_nonblocking(true).map(|()| socket)
    };
    let (tls, http, control) = (unix("tls.sock")?, unix("http.sock")?, unix("control.sock")?);
    let gate = gates.pop().filter(|_| gates.is_empty() && paths.is_empty()).ok_or("exactly one FRPS decision listener is needed")?;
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
