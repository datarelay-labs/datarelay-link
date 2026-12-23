use super::*;

fn view(name: &str, port: u16, routes: Value) -> Value {
    json!({"control_name": format!("{name}.lane.invalid"), "control_port": port, "identity": "one",
        "gate": format!("{name}-0123456789abcdef0123456789abcdef"), "routes": routes})
}

fn route(id: &str, host: &str, port: u16) -> Value {
    json!({"id": id, "host": host, "serve": "http", "proxy": id, "port": port, "idle": 60,
        "policy": "whitelist", "sources": [{"net": "192.0.2.0/24"}]})
}

fn router(max: usize, own: usize) -> Arc<Router> {
    Router::new(Config { inner_tls: "/nonexistent".into(), publisher_uids: vec![], frontend_uids: vec![],
        max_connections: max, max_per_lane: own, max_silence: Duration::from_secs(60) })
}

async fn send(router: &Router, value: Value) -> Value {
    router.command(value.to_string().as_bytes()).await
}

async fn publish(router: &Router, lane: &str, sequence: u64, port: u16, routes: Value) -> Value {
    send(router, json!({"op": "publish", "epoch": "e", "lane": lane, "sequence": sequence,
        "view": view(lane, port, routes)})).await
}

const IN: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
const OUT: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));

fn outcome(router: &Arc<Router>, host: &str, ip: IpAddr) -> Option<Refusal> {
    router.admit(host, Serve::Http, ip, false).err()
}

#[test]
fn source_networks() {
    let has = |net: &str, ip: &str| Net::parse(net).unwrap().contains(ip.parse().unwrap());
    assert!(has("192.0.2.0/24", "192.0.2.255") && !has("192.0.2.0/24", "192.0.3.0"));
    assert!(has("192.0.2.7", "::ffff:192.0.2.7") && has("0.0.0.0/0", "8.8.8.8"));
    assert!(!has("0.0.0.0/0", "2001:db8::1") && has("::/0", "2001:db8::1"));
    assert!(has("2001:db8::/32", "2001:db8:1::1") && !has("2001:db8::/32", "2001:db9::1"));
    for bad in ["", "192.0.2.0/33", "host", "192.0.2.0/-1", "2001:db8::/129"] {
        assert!(Net::parse(bad).is_none(), "{bad}");
    }
}

#[test]
fn head_takes_the_source_only_from_one_frontend_field() {
    let ok = b"GET / HTTP/1.1\r\nHost: A.example:443\r\nX-DRLink-Source: 192.0.2.9\r\nA: b\r\n\r\n";
    let head = Head::parse(ok).unwrap();
    assert_eq!((head.host.as_str(), head.source), ("a.example", IN));
    assert_eq!(head.forward(None), b"GET / HTTP/1.1\r\nHost: A.example:443\r\nA: b\r\n\r\n");
    assert_eq!(head.forward(Some("o.example")), b"GET / HTTP/1.1\r\nHost: o.example\r\nA: b\r\n\r\n");
    for bad in [&b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..],
        b"GET / HTTP/1.1\r\nX-DRLink-Source: 192.0.2.9\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\nX-DRLink-Source: 192.0.2.9\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX-DRLink-Source: 192.0.2.9\r\nx-drlink-source: 1.1.1.1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX-DRLink-Source : 192.0.2.9\r\n\r\n"] {
        assert!(Head::parse(bad).is_none());
    }
}

#[tokio::test]
async fn nothing_is_admitted_without_a_current_view() {
    let router = router(10, 10);
    assert_eq!(outcome(&router, "a.example", IN), Some(Refusal::Unknown));
    assert_eq!(publish(&router, "a", 1, 2000, json!([])).await["ok"], false);
    send(&router, json!({"op": "begin", "epoch": "e"})).await;
    assert_eq!(publish(&router, "a", 1, 2000, json!([route("a1", "a.example", 2001)])).await["ok"], true);
    assert_eq!(outcome(&router, "a.example", IN), None);
    assert_eq!(outcome(&router, "a.example", OUT), Some(Refusal::Denied));
    router.lock().alive = Some(Instant::now() - Duration::from_secs(61));
    assert_eq!(outcome(&router, "a.example", IN), Some(Refusal::Unavailable));
    assert_eq!(send(&router, json!({"op": "alive", "epoch": "e"})).await["ok"], true);
    assert_eq!(outcome(&router, "a.example", IN), None);
    send(&router, json!({"op": "begin", "epoch": "restored"})).await;
    assert_eq!(outcome(&router, "a.example", IN), Some(Refusal::Unknown));
}

#[tokio::test]
async fn older_views_and_foreign_names_are_refused() {
    let router = router(10, 10);
    send(&router, json!({"op": "begin", "epoch": "e"})).await;
    let one = json!([route("a1", "a.example", 2001)]);
    assert_eq!(publish(&router, "a", 5, 2000, one.clone()).await["ok"], true);
    assert_eq!(publish(&router, "a", 5, 2000, one.clone()).await["ok"], true, "repeating a view is harmless");
    assert_eq!(publish(&router, "a", 5, 2000, json!([])).await["ok"], false);
    assert_eq!(publish(&router, "a", 4, 2000, one.clone()).await["ok"], false);
    for routes in [json!([route("b1", "a.example", 3001)]), json!([route("b1", "b.example", 2001)]),
        json!([route("b1", "a.lane.invalid", 3001)]), json!([route("b1", "b.example", 3001), route("b1", "c.example", 3002)])] {
        assert_eq!(publish(&router, "b", 1, 3000, routes).await["ok"], false);
    }
    assert_eq!(publish(&router, "b", 1, 3000, json!([route("b1", "b.example", 3001)])).await["ok"], true);
    assert_eq!(send(&router, json!({"op": "withdraw", "epoch": "e", "lane": "a", "sequence": 6})).await["ok"], true);
    assert_eq!(publish(&router, "a", 5, 2000, one).await["ok"], false, "a withdrawn view does not return");
    let sync = send(&router, json!({"op": "sync", "epoch": "e", "lanes": {"c": 1}})).await;
    assert_eq!(sync["missing"], json!(["c"]));
    assert_eq!(outcome(&router, "b.example", IN), Some(Refusal::Unknown));
}

#[tokio::test]
async fn a_change_ends_only_what_it_no_longer_allows() {
    let router = router(10, 10);
    send(&router, json!({"op": "begin", "epoch": "e"})).await;
    publish(&router, "a", 1, 2000, json!([route("a1", "a.example", 2001), route("a2", "x.example", 2002)])).await;
    publish(&router, "b", 1, 3000, json!([route("b1", "b.example", 3001)])).await;
    let hold = |host: &str| {
        let ticket = router.admit(host, Serve::Http, IN, false).unwrap();
        let mut end = ticket.end.clone();
        let task = tokio::spawn(async move { let _ = end.changed().await; drop(ticket); });
        task
    };
    let (a1, a2, b1) = (hold("a.example"), hold("x.example"), hold("b.example"));
    let reply = publish(&router, "a", 2, 2000, json!([route("a1", "a.example", 2001)])).await;
    assert_eq!((&reply["ok"], &reply["ended"]), (&json!(true), &json!(1)));
    a2.await.unwrap();
    assert!(!a1.is_finished() && !b1.is_finished());
    // Expiry stops admission only; removing the source ends the connection.
    let mut expired = route("a1", "a.example", 2001);
    expired["sources"][0]["until"] = json!(1);
    assert_eq!(publish(&router, "a", 3, 2000, json!([expired])).await["ended"], 0);
    assert_eq!(outcome(&router, "a.example", IN), Some(Refusal::Denied));
    let mut removed = route("a1", "a.example", 2001);
    removed["sources"] = json!([]);
    assert_eq!(publish(&router, "a", 4, 2000, json!([removed])).await["ended"], 1);
    a1.await.unwrap();
    assert!(!b1.is_finished());
}

#[tokio::test]
async fn one_agent_cannot_use_up_the_server() {
    let router = router(3, 2);
    send(&router, json!({"op": "begin", "epoch": "e"})).await;
    publish(&router, "a", 1, 2000, json!([route("a1", "a.example", 2001)])).await;
    publish(&router, "b", 1, 3000, json!([route("b1", "b.example", 3001)])).await;
    let held: Vec<_> = (0..2).map(|_| router.admit("a.example", Serve::Http, IN, false).ok().unwrap()).collect();
    assert_eq!(outcome(&router, "a.example", IN), Some(Refusal::Busy));
    let other = router.admit("b.example", Serve::Http, IN, false).ok().unwrap();
    assert_eq!(outcome(&router, "b.example", IN), Some(Refusal::Busy));
    drop(held);
    drop(other);
    assert!(router.lock().active.is_empty());
}

#[tokio::test]
async fn frps_is_answered_only_for_what_was_published_and_admitted() {
    let router = router(10, 10);
    send(&router, json!({"op": "begin", "epoch": "e"})).await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    publish(&router, "a", 1, 1, json!([route("a1", "a.example", port)])).await;
    publish(&router, "b", 1, 2, json!([])).await;
    let (a, b) = ("a-0123456789abcdef0123456789abcdef", "b-0123456789abcdef0123456789abcdef");
    let ask = |gate: &str, op: &str, content: Value| router.gate(gate, json!({"op": op, "content": content}).to_string().as_bytes());
    let proxy = json!({"proxy_name": "a1", "proxy_type": "tcp", "remote_port": port});
    assert!(ask(a, "NewProxy", proxy.clone()) && !ask(b, "NewProxy", proxy.clone()) && !ask("unknown", "NewProxy", proxy));
    assert!(!ask(a, "NewProxy", json!({"proxy_name": "a2", "proxy_type": "tcp", "remote_port": port})));
    assert!(!ask(a, "NewProxy", json!({"proxy_name": "a1", "proxy_type": "http", "remote_port": port})));
    let ticket = router.admit("a.example", Serve::Http, IN, false).ok().unwrap();
    let stream = router.upstream(&ticket).await.unwrap();
    let user = json!({"proxy_name": "a1", "remote_addr": stream.local_addr().unwrap().to_string()});
    assert!(!ask(a, "NewUserConn", json!({"proxy_name": "a1", "remote_addr": "127.0.0.1:9"})));
    assert!(!ask(b, "NewUserConn", user.clone()));
    assert!(ask(a, "NewUserConn", user.clone()));
    assert!(!ask(a, "NewUserConn", user), "one admission is answered once");
}
