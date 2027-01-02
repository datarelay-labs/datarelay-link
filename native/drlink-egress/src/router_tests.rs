use super::*;

fn view(name: &str, port: u16, routes: Value) -> Value {
    let last = name.bytes().map(u32::from).sum::<u32>() % 200 + 2;
    json!({"owner": name, "address": format!("127.80.0.{last}"), "control_name": format!("{name}.lane.invalid"), "control_port": port, "identity": "one",
        "gate": format!("{name}-0123456789abcdef0123456789abcdef"), "routes": routes})
}

fn route(id: &str, host: &str, port: u16) -> Value {
    json!({"id": id, "host": host, "serve": "http", "scheme": "http", "proxy": id, "port": port, "idle": 60,
        "policy": "whitelist", "sources": [{"net": "192.0.2.0/24"}]})
}

fn router(max: usize, own: usize) -> Arc<Router> {
    Router::new(Config { inner_tls: "/nonexistent".into(), publisher_uids: vec![], frontend_uids: vec![],
        max_connections: max, max_per_lane: own, access_log: None })
}

async fn send(router: &Router, value: Value) -> Value {
    router.command(serde_json::from_value(value).unwrap()).await
}

async fn publish(router: &Router, lane: &str, port: u16, routes: Value) -> Value {
    send(router, json!({"op": "publish", "lane": lane, "view": view(lane, port, routes)})).await
}

const IN: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9));
const OUT: IpAddr = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 9));

fn outcome(router: &Arc<Router>, host: &str, ip: IpAddr) -> Option<Refusal> {
    router.admit(host, Serve::Http, ip, false).err()
}

/// The same table that tests/test-web-source-compilation.py asks the policy of the Control DB.
#[test]
fn both_policies_admit_the_sources_of_the_shared_table() {
    let table: Value = serde_json::from_str(include_str!("router_source_cases.json")).unwrap();
    let cases = table["cases"].as_array().unwrap();
    assert!(cases.len() >= 10);
    for case in cases {
        for policy in ["whitelist", "blacklist"] {
            let mut route = route("a1", "a.example", 2001);
            route["policy"] = json!(policy);
            route["sources"] = json!([{"net": case["net"]}]);
            let lane = compile(serde_json::from_value(view("a", 2000, json!([route]))).unwrap()).ok().unwrap();
            for (key, listed) in [("in", true), ("out", false)] {
                for ip in case[key].as_array().unwrap() {
                    let ip = ip.as_str().unwrap();
                    assert_eq!(lane.routes["a1"].allows(ip.parse().unwrap(), false), listed == (policy == "whitelist"),
                        "{policy} {} {ip}", case["net"]);
                }
            }
        }
    }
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
    let ok = b"GET / HTTP/1.1\r\nHost: A.example:443\r\nX-DRLink-Source: 192.0.2.9\r\nX-DRLink-Scheme: https\r\nA: b\r\n\r\n";
    let head = Head::parse(ok).unwrap();
    assert_eq!((head.host.as_str(), head.source, head.secure, head.target()), ("a.example", IN, true, &b"/"[..]));
    let old = b"GET /\xb0\xa1?\xa0 HTTP/1.1\r\nHost: a.example\r\nX-DRLink-Source: 192.0.2.9\r\nX-DRLink-Scheme: https\r\nReferer: \xa0\xc7\xd1\x85\r\n\r\n";
    let head = Head::parse(old).unwrap();
    assert_eq!(head.target(), b"/\xb0\xa1?\xa0");
    assert_eq!(head.forward(None), b"GET /\xb0\xa1?\xa0 HTTP/1.1\r\nHost: a.example\r\nReferer: \xa0\xc7\xd1\x85\r\n\r\n");
    let head = Head::parse(ok).unwrap();
    assert_eq!(head.forward(None), b"GET / HTTP/1.1\r\nHost: A.example:443\r\nA: b\r\n\r\n");
    assert_eq!(head.forward(Some("o.example")), b"GET / HTTP/1.1\r\nHost: o.example\r\nA: b\r\n\r\n");
    for bad in [&b"GET / HTTP/1.1\r\nHost: a\r\n\r\n"[..],
        b"GET / HTTP/1.1\r\nX-DRLink-Source: 192.0.2.9\r\nX-DRLink-Scheme: http\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX-DRLink-Source: 192.0.2.9\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX-DRLink-Source: 192.0.2.9\r\nX-DRLink-Scheme: ftp\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\nX-DRLink-Source: 192.0.2.9\r\nX-DRLink-Scheme: http\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX-DRLink-Source: 192.0.2.9\r\nx-drlink-source: 1.1.1.1\r\nX-DRLink-Scheme: http\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a\r\nX-DRLink-Source : 192.0.2.9\r\nX-DRLink-Scheme: http\r\n\r\n"] {
        assert!(Head::parse(bad).is_none());
    }
}

#[tokio::test]
async fn nothing_is_admitted_without_a_current_view() {
    let router = router(10, 10);
    assert_eq!(outcome(&router, "a.example", IN), Some(Refusal::Unknown));
    assert_eq!(publish(&router, "a", 2000, json!([])).await["ok"], false);
    send(&router, json!({"op": "begin", "epoch": "e"})).await;
    assert_eq!(publish(&router, "a", 2000, json!([route("a1", "a.example", 2001)])).await["ok"], true);
    assert_eq!(outcome(&router, "a.example", IN), None);
    assert_eq!(outcome(&router, "a.example", OUT), Some(Refusal::Denied));
    send(&router, json!({"op": "begin", "epoch": "e"})).await;
    assert_eq!(outcome(&router, "a.example", IN), None, "a new session of the same epoch keeps what is running");
    send(&router, json!({"op": "begin", "epoch": "restored"})).await;
    assert_eq!(outcome(&router, "a.example", IN), Some(Refusal::Unknown));
}

#[tokio::test]
async fn foreign_names_and_addresses_are_refused() {
    let router = router(10, 10);
    send(&router, json!({"op": "begin", "epoch": "e"})).await;
    assert_eq!(publish(&router, "a", 2000, json!([route("a1", "a.example", 2001)])).await["ok"], true);
    for routes in [json!([route("b1", "a.example", 3001)]), json!([route("b1", "a.lane.invalid", 3001)]),
        json!([route("b1", "b.example", 3001), route("b1", "c.example", 3002)])] {
        assert_eq!(publish(&router, "b", 3000, routes).await["ok"], false);
    }
    for (field, value) in [("address", "127.0.0.1"), ("address", "192.0.2.1"), ("gate", "short")] {
        let mut other = view("b", 3000, json!([]));
        other[field] = json!(value);
        assert_eq!(send(&router, json!({"op": "publish", "lane": "b", "view": other})).await["ok"], false, "{value}");
    }
    let mut same = view("b", 3000, json!([]));
    same["address"] = view("a", 1, json!([]))["address"].clone();
    assert_eq!(send(&router, json!({"op": "publish", "lane": "b", "view": same})).await["ok"], false);
    assert_eq!(publish(&router, "b", 3000, json!([route("b1", "b.example", 2001)])).await["ok"], true, "ports belong to an address");
    send(&router, json!({"op": "sync", "lanes": ["a"]})).await;
    assert_eq!(outcome(&router, "b.example", IN), Some(Refusal::Unknown));
    assert_eq!(outcome(&router, "a.example", IN), None);
}

/// The other end of the publisher connection.
struct Authority {
    lines: tokio::io::Lines<tokio::io::BufReader<tokio::net::unix::OwnedReadHalf>>,
    write: tokio::net::unix::OwnedWriteHalf,
}

impl Authority {
    async fn connect(router: &Arc<Router>) -> Self {
        use tokio::io::AsyncBufReadExt;
        let (ours, theirs) = UnixStream::pair().unwrap();
        tokio::spawn(router.clone().publisher(theirs));
        let (read, write) = ours.into_split();
        let mut this = Self { lines: tokio::io::BufReader::new(read).lines(), write };
        assert_eq!(this.call(json!({"op": "begin", "epoch": "e"})).await["ok"], true);
        assert_eq!(this.call(json!({"op": "publish", "lane": "a", "view": view("a", 1, json!([route("a1", "a.example", 2)]))})).await["ok"], true);
        this
    }
    async fn ready(router: &Arc<Router>) -> Self {
        let mut this = Self::connect(router).await;
        assert_eq!(this.call(json!({"op": "sync", "lanes": ["a"]})).await["ok"], true);
        this
    }
    async fn next(&mut self) -> Option<Value> {
        self.lines.next_line().await.ok().flatten().map(|l| serde_json::from_str(&l).unwrap())
    }
    async fn say(&mut self, value: Value) {
        self.write.write_all(format!("{value}\n").as_bytes()).await.unwrap();
    }
    async fn call(&mut self, value: Value) -> Value {
        self.say(value).await;
        self.next().await.unwrap()
    }
}

#[tokio::test]
async fn an_admission_waits_for_a_check_begun_after_it() {
    let router = router(10, 10);
    assert!(!router.verified().await, "no authority");
    let mut authority = Authority::connect(&router).await;
    assert!(!router.verified().await, "views are not complete yet");
    assert_eq!(authority.call(json!({"op": "sync", "lanes": ["a"]})).await["ok"], true);
    let ask = |r: &Arc<Router>| { let r = r.clone(); tokio::spawn(async move { r.verified().await }) };
    let first = ask(&router);
    let question = authority.next().await.unwrap();
    // This one arrives while the authority is already looking.
    let second = ask(&router);
    time::sleep(Duration::from_millis(50)).await;
    authority.say(json!({"op": "verified", "id": question["verify"], "ok": true})).await;
    assert!(first.await.unwrap());
    let again = authority.next().await.unwrap();
    assert!(!second.is_finished(), "an earlier check does not cover a later connection");
    authority.say(json!({"op": "verified", "id": again["verify"], "ok": false})).await;
    assert!(!second.await.unwrap());
    let third = ask(&router);
    let question = authority.next().await.unwrap();
    authority.say(json!({"op": "verified", "id": question["verify"], "ok": true})).await;
    assert!(third.await.unwrap(), "a refusal is not remembered either");
}

#[tokio::test]
async fn a_lost_silent_or_replaced_authority_admits_nothing() {
    let router = router(10, 10);
    let mut authority = Authority::ready(&router).await;
    let held = router.admit("a.example", Serve::Http, IN, false).ok().unwrap();
    let waiting = { let r = router.clone(); tokio::spawn(async move { r.verified().await }) };
    authority.next().await.unwrap();
    drop(authority);
    assert!(!waiting.await.unwrap());
    assert!(!router.verified().await);
    assert!(*held.end.borrow(), "admitted connections are not the authority's to lose");

    let mut silent = Authority::ready(&router).await;
    let began = Instant::now();
    assert!(!router.verified().await);
    assert!(began.elapsed() < Duration::from_secs(3));
    silent.next().await.unwrap();
    assert!(silent.next().await.is_none(), "an authority that does not answer is dropped");

    let mut old = Authority::ready(&router).await;
    let mut new = Authority::ready(&router).await;
    assert!(old.next().await.is_none());
    let asked = { let r = router.clone(); tokio::spawn(async move { r.verified().await }) };
    let question = new.next().await.unwrap();
    new.say(json!({"op": "verified", "id": question["verify"], "ok": true})).await;
    assert!(asked.await.unwrap());
}

#[tokio::test]
async fn many_waiting_connections_need_few_checks() {
    let router = router(10, 10);
    let mut authority = Authority::ready(&router).await;
    let asked: Vec<_> = (0..500).map(|_| { let r = router.clone(); tokio::spawn(async move { r.verified().await }) }).collect();
    let mut checks = 0;
    while !asked.iter().all(|t| t.is_finished()) {
        if let Ok(Some(question)) = time::timeout(Duration::from_millis(100), authority.next()).await {
            checks += 1;
            time::sleep(Duration::from_millis(5)).await;
            authority.say(json!({"op": "verified", "id": question["verify"], "ok": true})).await;
        }
    }
    assert!(checks <= 10, "{checks}");
}

#[tokio::test]
async fn a_change_ends_only_what_it_no_longer_allows() {
    let router = router(10, 10);
    send(&router, json!({"op": "begin", "epoch": "e"})).await;
    publish(&router, "a", 2000, json!([route("a1", "a.example", 2001), route("a2", "x.example", 2002)])).await;
    publish(&router, "b", 3000, json!([route("b1", "b.example", 3001)])).await;
    let hold = |host: &str| {
        let ticket = router.admit(host, Serve::Http, IN, false).unwrap();
        let mut end = ticket.end.clone();
        let task = tokio::spawn(async move { let _ = end.changed().await; drop(ticket); });
        task
    };
    let (a1, a2, b1) = (hold("a.example"), hold("x.example"), hold("b.example"));
    let reply = publish(&router, "a", 2000, json!([route("a1", "a.example", 2001)])).await;
    assert_eq!((&reply["ok"], &reply["ended"]), (&json!(true), &json!(1)));
    a2.await.unwrap();
    assert!(!a1.is_finished() && !b1.is_finished());
    // Expiry stops admission only; removing the source ends the connection.
    let mut expired = route("a1", "a.example", 2001);
    expired["sources"][0]["until"] = json!(1);
    assert_eq!(publish(&router, "a", 2000, json!([expired])).await["ended"], 0);
    assert_eq!(outcome(&router, "a.example", IN), Some(Refusal::Denied));
    let mut removed = route("a1", "a.example", 2001);
    removed["sources"] = json!([]);
    assert_eq!(publish(&router, "a", 2000, json!([removed])).await["ended"], 1);
    a1.await.unwrap();
    assert!(!b1.is_finished());
}

#[tokio::test]
async fn one_agent_cannot_use_up_the_server() {
    let router = router(3, 2);
    send(&router, json!({"op": "begin", "epoch": "e"})).await;
    publish(&router, "a", 2000, json!([route("a1", "a.example", 2001)])).await;
    publish(&router, "b", 3000, json!([route("b1", "b.example", 3001)])).await;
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
    let listener = TcpListener::bind("127.80.0.99:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    publish(&router, "a", 1, json!([route("a1", "a.example", port)])).await;
    publish(&router, "b", 2, json!([])).await;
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
    assert!(!ask(a, "NewUserConn", user.clone()), "one admission is answered once");
    // The kernel gives the port of a finished connection to the next visitor at once. The end of
    // the first ticket comes a moment later and must leave the admission of that visitor alone.
    let local = stream.local_addr().unwrap();
    drop(stream);
    let next = router.admit("a.example", Serve::Http, IN, false).ok().unwrap();
    router.expect(&next, local).unwrap();
    drop(ticket);
    assert!(ask(a, "NewUserConn", user.clone()), "the admission of the next visitor was taken away");
    // An admission that nobody asked about still ends with its ticket.
    router.expect(&next, local).unwrap();
    drop(next);
    assert!(!ask(a, "NewUserConn", user) && router.lock().expected.is_empty());
}

#[tokio::test]
async fn sources_that_are_not_admitted_take_no_place_of_the_others() {
    let router = router(100, 40);
    send(&router, json!({"op": "begin", "epoch": "e"})).await;
    assert_eq!(publish(&router, "a", 2000, json!([route("a1", "a.example", 2001)])).await["ok"], true);
    let open = |ip, outer| router.admit("a.example", Serve::Http, ip, outer);
    let strangers: Vec<_> = (0..40 / STRANGER_SHARE).map(|_| open(OUT, true).ok().unwrap()).collect();
    assert_eq!(open(OUT, true).err(), Some(Refusal::Busy));
    let admitted: Vec<_> = (0..40).map(|_| open(IN, true).ok().unwrap()).collect();
    assert_eq!(open(IN, true).err(), Some(Refusal::Busy));
    drop(strangers);
    assert!(open(OUT, true).is_ok());
    drop(admitted);
}
