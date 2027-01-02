use axum::body::Bytes;
use axum::extract::{ConnectInfo, DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::STANDARD as BASE64;
use base64::Engine;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::env;
use std::net::SocketAddr;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::net::TcpListener;
mod control_transport;
mod owner_watchdog;
#[path = "../../drlink-mcp-runtime/src/file_ops.rs"]
mod file_ops;
mod file_worker;
use control_transport::ControlTransport;
use tokio::process::{Child, Command};
use tokio::time::sleep;

const MCP_VERSION: &str = "2026-07-28";
const HANDSHAKE_VERSIONS: &[&str] = &["2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"];
const SERVER_INFO_META: &str = "io.modelcontextprotocol/serverInfo";
const PROTOCOL_VERSION_META: &str = "io.modelcontextprotocol/protocolVersion";
const CLIENT_CAPS_META: &str = "io.modelcontextprotocol/clientCapabilities";
const INSTRUCTIONS: &str = "Data Relay Link MCP Bridge. Tools operate on authorized Managed Hosts; the Server-self target is optional and separately authorized by AI Access. OAuth authenticates the AI Identity but never grants permissions. DRLink re-evaluates AI Identity and AI Access on each tools/call.";

/// Requests one AI Identity may send in a minute, from all its addresses and tokens together.
const IDENTITY_LIMIT: u32 = 600;
/// Requests one address may send in a minute with tokens that are not known to be valid.
const UNVERIFIED_LIMIT: u32 = 120;
/// Failed authentications in a minute, of one address and of one token.
const FAILURE_LIMIT: u32 = 30;
/// How long a valid token stays known, so that failures of others at its address do not stop it.
const KNOWN_TOKEN_S: u64 = 3600;
/// Sources tracked for each purpose.
const RATE_TABLE_MAX: usize = 4096;
/// Purpose -> source -> (start of the window, requests in it, its length).
type Rates = HashMap<String, HashMap<String, (u64, u32, u64)>>;

#[derive(Clone)]
struct AppState {
    control: ControlTransport,
    rates: Arc<Mutex<Rates>>,
    metadata: PublicReply,
    health: PublicReply,
}

/// The public address as the control plane reports it now. An operator can change it while this
/// service runs, so it is never kept from the start, and it never comes from the request.
fn reported_base(reply: &Value) -> Option<String> {
    reply
        .get("base")
        .and_then(Value::as_str)
        .filter(|base| !base.is_empty())
        .map(str::to_string)
}

/// The challenge of a request without a valid token. RFC 9728 places the metadata of the resource
/// `<base>/mcp` at `<base>/.well-known/oauth-protected-resource/mcp`.
async fn bearer_challenge(state: &AppState) -> Option<String> {
    let reply = state.metadata.get(&state.control, "oauth_metadata").await.ok()?;
    if reply.get("ok") != Some(&Value::Bool(true)) {
        return None;
    }
    let base = reported_base(&reply)?;
    Some(format!(
        "Bearer realm=\"drlink-mcp\", resource_metadata=\"{base}/.well-known/oauth-protected-resource/mcp\""
    ))
}

/// One answer for everybody who asks without a token. At most one question at a time, and one a
/// second, reaches the control plane: these requests must not take the places of the callers with one.
#[derive(Clone, Default)]
struct PublicReply(Arc<tokio::sync::Mutex<Option<(Instant, Value)>>>);

impl PublicReply {
    async fn get(&self, control: &ControlTransport, op: &str) -> Result<Value, String> {
        let mut last = self.0.lock().await;
        if let Some((at, reply)) = last.as_ref() {
            if at.elapsed() < Duration::from_secs(1) {
                return Ok(reply.clone());
            }
        }
        let reply = control.call(json!({"op":op})).await?;
        *last = (reply.get("ok") == Some(&Value::Bool(true))).then(|| (Instant::now(), reply.clone()));
        Ok(reply)
    }
}

fn rpc_error(id: &Value, code: i64, message: &str, data: Option<Value>) -> Value {
    let mut error = json!({"code": code, "message": message});
    if let Some(data) = data {
        error["data"] = data;
    }
    json!({"jsonrpc":"2.0", "id":id, "error":error})
}

/// Set once when the service is told to stop.
static STOPPING: AtomicBool = AtomicBool::new(false);

/// Every limit counts one minute at most, so that is when a refused caller may come again.
async fn tell_when(mut response: Response) -> Response {
    if response.status() == StatusCode::TOO_MANY_REQUESTS {
        response.headers_mut().entry(header::RETRY_AFTER).or_insert(HeaderValue::from_static("60"));
    }
    response
}

fn server_info() -> Value {
    json!({"name":"data-relay-link", "title":"Data Relay Link", "version":"2.4.0"})
}

fn with_server_meta(mut value: Value) -> Value {
    if !value.is_object() {
        value = json!({"value":value});
    }
    if let Some(object) = value.as_object_mut() {
        let meta = object.entry("_meta").or_insert_with(|| json!({}));
        if !meta.is_object() {
            *meta = json!({});
        }
        meta[SERVER_INFO_META] = server_info();
    }
    value
}

fn rpc_result(id: &Value, result: Value) -> Value {
    json!({"jsonrpc":"2.0", "id":id, "result":with_server_meta(result)})
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
}

fn requested_protocol(body: &Value, headers: &HeaderMap) -> Option<String> {
    // A request without parameters leaves "params" out.
    let params = body.get("params").unwrap_or(&Value::Null);
    if let Some(version) = params.get("protocolVersion").and_then(Value::as_str) {
        if !version.trim().is_empty() {
            return Some(version.trim().to_string());
        }
    }
    if let Some(version) = params
        .get("_meta")
        .and_then(|m| m.get(PROTOCOL_VERSION_META))
        .and_then(Value::as_str)
    {
        if !version.trim().is_empty() {
            return Some(version.trim().to_string());
        }
    }
    let value = header(headers, "MCP-Protocol-Version").trim();
    (!value.is_empty()).then(|| value.to_string())
}

fn name_header(headers: &HeaderMap) -> String {
    let value = header(headers, "Mcp-Name");
    if value.starts_with("=?base64?") && value.ends_with("?=") {
        let encoded = &value[9..value.len() - 2];
        if let Ok(bytes) = BASE64.decode(encoded) {
            if let Ok(decoded) = String::from_utf8(bytes) {
                return decoded;
            }
        }
    }
    value.to_string()
}

fn header_mismatch(id: &Value, message: &str) -> Value {
    rpc_error(id, -32020, message, Some(json!({"name":"HeaderMismatch"})))
}

fn validate_protocol(body: &Value, headers: &HeaderMap) -> Result<(), (StatusCode, Value)> {
    let id = body.get("id").cloned().unwrap_or(Value::Null);
    let method = body.get("method").and_then(Value::as_str).unwrap_or("");
    let params = body.get("params").and_then(Value::as_object);
    let mcp_method = header(headers, "Mcp-Method");
    let requested = requested_protocol(body, headers);

    if method == "initialize" {
        if !mcp_method.is_empty() && mcp_method != method {
            return Err((
                StatusCode::BAD_REQUEST,
                header_mismatch(
                    &id,
                    "Mcp-Method header does not match the request body's method",
                ),
            ));
        }
        let classic = params
            .and_then(|p| p.get("protocolVersion"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty());
        if classic == Some(MCP_VERSION) {
            return Err((
                StatusCode::BAD_REQUEST,
                rpc_error(
                    &id,
                    -32022,
                    "Unsupported protocol version for initialize; use server/discover",
                    Some(
                        json!({"supported":["2025-11-25"],"modern":[MCP_VERSION],"requested":classic}),
                    ),
                ),
            ));
        }
        if let Some(classic) = classic {
            if !HANDSHAKE_VERSIONS.contains(&classic) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    rpc_error(
                        &id,
                        -32022,
                        "Unsupported protocol version",
                        Some(
                            json!({"supported":HANDSHAKE_VERSIONS,"modern":[MCP_VERSION],"requested":classic}),
                        ),
                    ),
                ));
            }
        }
        return Ok(());
    }

    if method == "ping" || method == "notifications/initialized" {
        if !mcp_method.is_empty() && mcp_method != method {
            return Err((
                StatusCode::BAD_REQUEST,
                header_mismatch(
                    &id,
                    "Mcp-Method header does not match the request body's method",
                ),
            ));
        }
        if method == "notifications/initialized" && requested.as_deref() == Some(MCP_VERSION) {
            return Err((
                StatusCode::BAD_REQUEST,
                rpc_error(
                    &id,
                    -32022,
                    "notifications/initialized is not used on this stateless protocol",
                    Some(json!({"supported":HANDSHAKE_VERSIONS,"requested":requested})),
                ),
            ));
        }
        if let Some(version) = requested.as_deref() {
            if version != MCP_VERSION && !HANDSHAKE_VERSIONS.contains(&version) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    rpc_error(
                        &id,
                        -32022,
                        "Unsupported protocol version",
                        Some(
                            json!({"supported":[HANDSHAKE_VERSIONS,MCP_VERSION],"requested":version}),
                        ),
                    ),
                ));
            }
        }
        return Ok(());
    }

    let params_value = body.get("params").and_then(Value::as_object);
    let classic = requested
        .as_deref()
        .is_some_and(|v| HANDSHAKE_VERSIONS.contains(&v));
    let legacy_shape = requested.is_none()
        && match body.get("params") {
            None => true,
            Some(params) => params
                .as_object()
                .is_some_and(|p| !p.get("_meta").is_some_and(Value::is_object)),
        };
    if classic || legacy_shape {
        let proto = header(headers, "MCP-Protocol-Version");
        if !proto.is_empty() && !HANDSHAKE_VERSIONS.contains(&proto) {
            return Err((
                StatusCode::BAD_REQUEST,
                rpc_error(
                    &id,
                    -32022,
                    "Unsupported protocol version",
                    Some(json!({"supported":HANDSHAKE_VERSIONS,"requested":proto})),
                ),
            ));
        }
        if !mcp_method.is_empty() && mcp_method != method {
            return Err((
                StatusCode::BAD_REQUEST,
                header_mismatch(
                    &id,
                    "Mcp-Method header does not match the request body's method",
                ),
            ));
        }
        if let Some(key) = name_bearing(method) {
            let body_name = params_value
                .and_then(|p| p.get(key))
                .and_then(Value::as_str);
            let header_name = name_header(headers);
            if body_name.is_some_and(|n| !header_name.is_empty() && n != header_name) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    header_mismatch(&id, "Mcp-Name header does not match the request body"),
                ));
            }
        }
        return Ok(());
    }

    let meta = params_value
        .and_then(|p| p.get("_meta"))
        .and_then(Value::as_object);
    let Some(meta) = meta else {
        return Err((
            StatusCode::BAD_REQUEST,
            rpc_error(
                &id,
                -32602,
                "params._meta must be an object carrying protocol and client capabilities",
                None,
            ),
        ));
    };
    let Some(proto_meta) = meta.get(PROTOCOL_VERSION_META).and_then(Value::as_str) else {
        return Err((
            StatusCode::BAD_REQUEST,
            rpc_error(
                &id,
                -32602,
                "params._meta is missing protocol version",
                None,
            ),
        ));
    };
    if !meta.contains_key(CLIENT_CAPS_META) {
        return Err((
            StatusCode::BAD_REQUEST,
            rpc_error(
                &id,
                -32602,
                "params._meta is missing client capabilities",
                None,
            ),
        ));
    }
    let proto = header(headers, "MCP-Protocol-Version");
    if proto.is_empty() || proto != proto_meta {
        return Err((
            StatusCode::BAD_REQUEST,
            header_mismatch(
                &id,
                "MCP-Protocol-Version header does not match request envelope",
            ),
        ));
    }
    if mcp_method != method {
        return Err((
            StatusCode::BAD_REQUEST,
            header_mismatch(
                &id,
                "Mcp-Method header does not match the request body's method",
            ),
        ));
    }
    if let Some(key) = name_bearing(method) {
        let body_name = params_value
            .and_then(|p| p.get(key))
            .and_then(Value::as_str);
        let header_name = name_header(headers);
        if body_name.is_some_and(|n| n != header_name)
            || (method == "tools/call" && header_name.is_empty())
        {
            return Err((
                StatusCode::BAD_REQUEST,
                header_mismatch(&id, "Mcp-Name header does not match the request body"),
            ));
        }
    }
    if proto_meta != MCP_VERSION {
        return Err((
            StatusCode::BAD_REQUEST,
            rpc_error(
                &id,
                -32022,
                "Unsupported protocol version",
                Some(json!({"supported":[MCP_VERSION],"requested":proto_meta})),
            ),
        ));
    }
    Ok(())
}

fn name_bearing(method: &str) -> Option<&'static str> {
    match method {
        "tools/call" | "prompts/get" => Some("name"),
        "resources/read" => Some("uri"),
        _ => None,
    }
}

async fn control_call(state: &AppState, request: Value) -> Result<Value, String> {
    state.control.call(request).await
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
    let value = header(headers, "Authorization");
    let (kind, token) = value.split_once(' ')?;
    if kind.eq_ignore_ascii_case("bearer") && !token.trim().is_empty() {
        Some(token.trim())
    } else {
        None
    }
}

fn origin_allowed(headers: &HeaderMap) -> bool {
    let origin = header(headers, "Origin");
    if origin.is_empty() {
        return true;
    }
    let Ok(parsed) = url::Url::parse(origin) else {
        return false;
    };
    if !parsed.username().is_empty()
        || parsed.password().is_some()
        || parsed.query().is_some()
        || parsed.fragment().is_some()
        || !matches!(parsed.path(), "" | "/")
        || !matches!(parsed.scheme(), "http" | "https")
    {
        return false;
    }
    let origin_host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
    let authority = header(headers, "Host");
    let request_host = url::Url::parse(&format!("http://{}", authority))
        .ok()
        .and_then(|value| value.host_str().map(str::to_ascii_lowercase))
        .unwrap_or_default();
    let local_host = matches!(request_host.as_str(), "127.0.0.1" | "localhost" | "::1");
    if matches!(origin_host.as_str(), "127.0.0.1" | "localhost" | "::1") {
        return true;
    }
    if env::var("DRLINK_MCP_ALLOWED_ORIGINS")
        .ok()
        .is_some_and(|items| items.split(',').any(|v| v.trim() == origin))
    {
        return true;
    }
    !local_host && parsed.scheme() == "https"
}

async fn health(State(state): State<AppState>) -> Response {
    match state.health.get(&state.control, "health").await {
        Ok(reply) if reply.get("ok") == Some(&Value::Bool(true)) => {
            let status = reply.get("status").cloned().unwrap_or(json!({}));
            (StatusCode::OK, Json(json!({"status":if status.get("mcp_configured")==Some(&Value::Bool(true)) {"Healthy"} else {"Not configured"},"revision":status.get("revision"),"service":"drlink-mcp-server"}))).into_response()
        }
        _ => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"status":"control plane unavailable"})),
        )
            .into_response(),
    }
}

fn parse_form(input: &[u8]) -> HashMap<String, String> {
    let mut fields = HashMap::new();
    for (key, value) in url::form_urlencoded::parse(input) {
        fields
            .entry(key.into_owned())
            .or_insert_with(|| value.into_owned());
    }
    fields
}

/// One IPv6 host commonly has a whole /64, so its addresses count together.
fn rate_source(source: &str) -> String {
    match source.parse::<std::net::Ipv6Addr>() {
        Ok(ip) => format!("{:x}/64", u128::from(ip) >> 64),
        Err(_) => source.to_string(),
    }
}

fn rate_limited(state: &AppState, bucket: &str, source: &str, limit: u32, window_s: u64) -> bool {
    count(state, bucket, rate_source(source), window_s) > limit
}

/// The place of a token in the tables. The token itself is not kept; the hash is keyed anew at every start.
fn token_key(token: &str) -> String {
    use std::hash::BuildHasher;
    static KEYS: std::sync::OnceLock<[std::collections::hash_map::RandomState; 2]> = std::sync::OnceLock::new();
    let keys = KEYS.get_or_init(Default::default);
    format!("{:016x}{:016x}", keys[0].hash_one(token), keys[1].hash_one(token))
}

/// What was counted in the running window, without counting.
fn counted(state: &AppState, bucket: &str, key: &str) -> u32 {
    let now = unix_seconds();
    let Ok(rates) = state.rates.lock() else {
        return u32::MAX;
    };
    match rates.get(bucket).and_then(|table| table.get(key)) {
        Some((started, count, window)) if now.saturating_sub(*started) < *window => *count,
        _ => 0,
    }
}

fn forget(state: &AppState, bucket: &str, key: &str) {
    if let Some(table) = state.rates.lock().ok().as_mut().and_then(|rates| rates.get_mut(bucket)) {
        table.remove(key);
    }
}

/// Whether to refuse before the control plane is asked. A token that was valid a moment ago passes: a caller
/// who fails must not shut out the others behind the same NAT gateway or hosted AI service.
fn refuse_unverified(state: &AppState, source: &str, token: Option<&str>) -> bool {
    if let Some(token) = token {
        if counted(state, "badtoken", token) >= FAILURE_LIMIT {
            return true;
        }
        if counted(state, "known", token) > 0 {
            return false;
        }
    }
    counted(state, "authfail", &rate_source(source)) >= FAILURE_LIMIT
        || rate_limited(state, "unverified", source, UNVERIFIED_LIMIT, 60)
}

/// A token that keeps failing counts once against its address, and then only against itself.
fn count_failure(state: &AppState, source: &str, token: Option<&str>) {
    let first = match token {
        Some(token) => {
            forget(state, "known", token);
            count(state, "badtoken", token.to_string(), 60) == 1
        }
        None => true,
    };
    if first {
        count(state, "authfail", rate_source(source), 60);
    }
}

fn too_many_requests() -> Response {
    (StatusCode::TOO_MANY_REQUESTS, Json(json!({"error":"rate_limited"}))).into_response()
}

fn unix_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|v| v.as_secs())
        .unwrap_or(0)
}

/// Count one more in the running window of this key and give the number.
fn count(state: &AppState, bucket: &str, key: String, window_s: u64) -> u32 {
    let now = unix_seconds();
    let Ok(mut rates) = state.rates.lock() else {
        return u32::MAX;
    };
    let rates = rates.entry(bucket.to_string()).or_default();
    // Only a source that is not tracked yet needs a free slot. Entries are evicted
    // by their own window. A table full of live windows forgets the oldest: many
    // sources at once must not shut everybody else out.
    if !rates.contains_key(&key) && rates.len() >= RATE_TABLE_MAX {
        rates.retain(|_, (started, _, window)| now.saturating_sub(*started) < *window);
        if rates.len() >= RATE_TABLE_MAX {
            let oldest = rates.iter().min_by_key(|(_, entry)| entry.0).map(|(source, _)| source.clone());
            if let Some(source) = oldest {
                rates.remove(&source);
            }
        }
    }
    let entry = rates.entry(key).or_insert((now, 0, window_s));
    if now.saturating_sub(entry.0) >= window_s {
        *entry = (now, 0, window_s);
    }
    entry.1 = entry.1.saturating_add(1);
    entry.1
}

/// Headers a reverse proxy uses to name the real client. They are forwarded to
/// the Control Plane verbatim so it can resolve the source and refuse the
/// loopback auto-approval shortcut for any relayed request.
const PROXY_IDENTITY_HEADERS: [&str; 5] = [
    "X-Forwarded-For",
    "X-Real-IP",
    "Forwarded",
    "CF-Connecting-IP",
    "True-Client-IP",
];

fn forwarded_header_map(headers: &HeaderMap) -> serde_json::Map<String, Value> {
    let mut forwarded = serde_json::Map::new();
    for name in PROXY_IDENTITY_HEADERS {
        let value = header(headers, name);
        if !value.is_empty() {
            forwarded.insert(name.to_string(), json!(value));
        }
    }
    forwarded
}

/// Rightmost forwarded hop that is not itself a loopback proxy. A proxy appends
/// the address it observed, so hops to its left are client-controlled and must
/// never pick the source or rate-limit identity. `None` for an empty chain, an
/// unparseable hop, or a chain made only of loopback hops.
fn trusted_forwarded_hop(chain: &str) -> Option<std::net::IpAddr> {
    for part in chain.rsplit(',') {
        let ip = part.trim().parse::<std::net::IpAddr>().ok()?;
        let ip = match ip {
            std::net::IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map_or(std::net::IpAddr::V6(v6), std::net::IpAddr::V4),
            v4 => v4,
        };
        if !ip.is_loopback() {
            return Some(ip);
        }
    }
    None
}

fn client_source(peer: SocketAddr, headers: &HeaderMap) -> String {
    if peer.ip().is_loopback() {
        let chain = header(headers, "X-Forwarded-For");
        let forwarded = if chain.trim().is_empty() {
            trusted_forwarded_hop(header(headers, "X-Real-IP"))
        } else {
            trusted_forwarded_hop(chain)
        };
        if let Some(ip) = forwarded {
            return ip.to_string();
        }
    }
    peer.ip().to_string()
}

fn cors(response: &mut Response) {
    let h = response.headers_mut();
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    h.insert(
        header::ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static(
            "Authorization, Content-Type, MCP-Protocol-Version, Mcp-Method, Mcp-Name",
        ),
    );
    // Without this a page sees that it is refused, but not where to authorize or when to come again.
    h.insert(
        header::ACCESS_CONTROL_EXPOSE_HEADERS,
        HeaderValue::from_static("WWW-Authenticate, Retry-After"),
    );
    h.insert(
        header::ACCESS_CONTROL_MAX_AGE,
        HeaderValue::from_static("600"),
    );
}

async fn oauth_metadata(
    State(state): State<AppState>,
    uri: Uri,
) -> Response {
    let Ok(reply) = state.metadata.get(&state.control, "oauth_metadata").await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"temporarily_unavailable"})),
        )
            .into_response();
    };
    let path = uri.path();
    let payload = if path == "/.well-known/oauth-authorization-server" {
        reply.get("authorization_server").cloned()
    } else {
        reply.get("resource").cloned()
    };
    match payload {
        Some(value) => {
            let mut response = (StatusCode::OK, Json(value)).into_response();
            cors(&mut response);
            response
        }
        None => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(json!({"error":"temporarily_unavailable"})),
        )
            .into_response(),
    }
}

fn query_fields(uri: &Uri) -> HashMap<String, String> {
    parse_form(uri.query().unwrap_or("").as_bytes())
}

fn html_escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn approval_page(id: &str, command: &str, continue_url: &str) -> Response {
    let page = format!("<!doctype html><html><head><meta charset=\"utf-8\"><title>DRLink AI Identity approval</title></head><body><h1>Approve Data Relay Link connection</h1><p>Pending request ID:</p><pre>{}</pre><p>On the DRLink Server, review and approve this connection using:</p><pre>{}</pre><p>After approval, select Retry to finish the connection.</p><p><a href=\"{}\">Retry</a></p><p>This is a consent page, not a management UI.</p></body></html>", html_escape(id), html_escape(command), html_escape(continue_url));
    let mut response = (StatusCode::OK, page).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn redirect_uri(base_uri: &str, values: &[(String, String)]) -> Result<String, ()> {
    let mut url = url::Url::parse(base_uri).map_err(|_| ())?;
    for (key, value) in values {
        url.query_pairs_mut().append_pair(key, value);
    }
    Ok(url.to_string())
}

fn oauth_error(status: StatusCode, kind: &str, description: Option<&str>) -> Response {
    let mut value = json!({"error":kind});
    if let Some(description) = description {
        value["error_description"] = json!(description);
    }
    let mut response = (status, Json(value)).into_response();
    cors(&mut response);
    response
}

async fn oauth_authorize(
    State(state): State<AppState>,
    uri: Uri,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
) -> Response {
    if !origin_allowed(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error":"invalid origin"})),
        )
            .into_response();
    }
    let source = client_source(peer, &headers);
    if rate_limited(&state, "authorize", &source, 12, 60) {
        return oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            Some("authorization rate limit exceeded; retry later"),
        );
    }
    let fields = query_fields(&uri);
    let forwarded = forwarded_header_map(&headers);
    let reply = match control_call(&state, json!({"op":"oauth_authorize","fields":fields,"peer":peer.ip().to_string(),"forwarded_headers":forwarded})).await {
        Ok(value) => value,
        Err(_) => return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", Some("authorization source unavailable")),
    };
    if reply.get("ok") != Some(&Value::Bool(true)) {
        let status = reply
            .get("status")
            .and_then(Value::as_u64)
            .map(|v| StatusCode::from_u16(v as u16).unwrap_or(StatusCode::BAD_REQUEST))
            .unwrap_or(StatusCode::BAD_REQUEST);
        return oauth_error(
            status,
            reply
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("invalid_request"),
            reply.get("description").and_then(Value::as_str),
        );
    }
    match reply.get("kind").and_then(Value::as_str) {
        Some("approved") => {
            let Some(issuer) = reported_base(&reply) else {
                return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", None);
            };
            let approved = reply.get("approved").cloned().unwrap_or(json!({}));
            let redirect = approved
                .get("redirect_uri")
                .and_then(Value::as_str)
                .unwrap_or("");
            let mut params = vec![
                (
                    "code".to_string(),
                    approved
                        .get("code")
                        .and_then(Value::as_str)
                        .unwrap_or("")
                        .to_string(),
                ),
                ("iss".to_string(), issuer),
            ];
            if let Some(value) = approved.get("state").and_then(Value::as_str) {
                if !value.is_empty() {
                    params.push(("state".into(), value.into()));
                }
            }
            let Ok(location) = redirect_uri(redirect, &params) else {
                return oauth_error(
                    StatusCode::BAD_REQUEST,
                    "invalid_request",
                    Some("invalid redirect URI"),
                );
            };
            let mut response = StatusCode::FOUND.into_response();
            if let Ok(value) = HeaderValue::from_str(&location) {
                response.headers_mut().insert(header::LOCATION, value);
            }
            response
                .headers_mut()
                .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Some("pending") => {
            let token = reply
                .get("completion_token")
                .and_then(Value::as_str)
                .unwrap_or("");
            let continue_url = format!(
                "/oauth/continue?t={}",
                url::form_urlencoded::byte_serialize(token.as_bytes()).collect::<String>()
            );
            approval_page(
                reply.get("id").and_then(Value::as_str).unwrap_or(""),
                reply
                    .get("approval_command")
                    .and_then(Value::as_str)
                    .unwrap_or(""),
                &continue_url,
            )
        }
        _ => oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("unexpected authorization response"),
        ),
    }
}

async fn oauth_continue(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    uri: Uri,
) -> Response {
    // Every call reads the control database. A waiting page asks a few times a minute.
    if rate_limited(&state, "continue", &client_source(peer, &headers), 120, 60) {
        return oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            Some("authorization rate limit exceeded"),
        );
    }
    let token = query_fields(&uri).remove("t").unwrap_or_default();
    let reply = match control_call(&state, json!({"op":"oauth_complete","token":token})).await {
        Ok(value) => value,
        Err(_) => {
            return oauth_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                None,
            )
        }
    };
    if reply.get("ok") != Some(&Value::Bool(true)) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            reply
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("invalid_request"),
            reply.get("description").and_then(Value::as_str),
        );
    }
    let result = reply.get("result").cloned().unwrap_or(json!({}));
    if result.get("status").and_then(Value::as_str) == Some("pending") {
        let token = query_fields(&uri).remove("t").unwrap_or_default();
        let continue_url = format!(
            "/oauth/continue?t={}",
            url::form_urlencoded::byte_serialize(token.as_bytes()).collect::<String>()
        );
        return approval_page(
            result.get("id").and_then(Value::as_str).unwrap_or(""),
            result
                .get("approval_command")
                .and_then(Value::as_str)
                .unwrap_or(""),
            &continue_url,
        );
    }
    let redirect = result
        .get("redirect_uri")
        .and_then(Value::as_str)
        .unwrap_or("");
    let Some(issuer) = reported_base(&result) else {
        return oauth_error(StatusCode::SERVICE_UNAVAILABLE, "temporarily_unavailable", None);
    };
    let mut params = vec![("iss".to_string(), issuer)];
    match result.get("status").and_then(Value::as_str) {
        Some("approved") => params.push((
            "code".into(),
            result
                .get("code")
                .and_then(Value::as_str)
                .unwrap_or("")
                .into(),
        )),
        Some("denied") => {
            params.push((
                "error".into(),
                result
                    .get("error")
                    .and_then(Value::as_str)
                    .unwrap_or("access_denied")
                    .into(),
            ));
            params.push((
                "error_description".into(),
                result
                    .get("error_description")
                    .and_then(Value::as_str)
                    .unwrap_or("denied")
                    .into(),
            ));
        }
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_request",
                Some("unexpected authorization status"),
            )
        }
    }
    if let Some(value) = result.get("state").and_then(Value::as_str) {
        if !value.is_empty() {
            params.push(("state".into(), value.into()));
        }
    }
    let Ok(location) = redirect_uri(redirect, &params) else {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_request",
            Some("invalid redirect URI"),
        );
    };
    let mut response = StatusCode::FOUND.into_response();
    if let Ok(value) = HeaderValue::from_str(&location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn oauth_register(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    if !origin_allowed(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error":"invalid origin"})),
        )
            .into_response();
    }
    let source = client_source(peer, &headers);
    if rate_limited(&state, "register", &source, 20, 60) {
        return oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            Some("registration rate limit exceeded"),
        );
    }
    let Ok(metadata) = serde_json::from_slice::<Value>(&body) else {
        return oauth_error(StatusCode::BAD_REQUEST, "invalid_client_metadata", None);
    };
    let reply = match control_call(&state, json!({"op":"oauth_register","metadata":metadata})).await
    {
        Ok(v) => v,
        Err(_) => {
            return oauth_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                None,
            )
        }
    };
    if reply.get("ok") == Some(&Value::Bool(true)) {
        let mut response = (
            StatusCode::CREATED,
            Json(reply.get("client").cloned().unwrap_or(json!({}))),
        )
            .into_response();
        cors(&mut response);
        response
    } else {
        oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_client_metadata",
            reply.get("description").and_then(Value::as_str),
        )
    }
}

async fn oauth_token(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    if !origin_allowed(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error":"invalid origin"})),
        )
            .into_response();
    }
    let source = client_source(peer, &headers);
    if rate_limited(&state, "token", &source, 60, 60) {
        return oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            Some("token rate limit exceeded"),
        );
    }
    let mut fields = if header(&headers, "Content-Type").starts_with("application/json") {
        match serde_json::from_slice::<HashMap<String, Value>>(&body) {
            Ok(values) => values
                .into_iter()
                .map(|(k, v)| {
                    (
                        k,
                        v.as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| v.to_string()),
                    )
                })
                .collect(),
            Err(_) => return oauth_error(StatusCode::BAD_REQUEST, "invalid_request", None),
        }
    } else {
        parse_form(&body)
    };
    let auth = header(&headers, "Authorization");
    if auth.to_ascii_lowercase().starts_with("basic ") {
        if let Ok(decoded) = BASE64.decode(auth.split_once(' ').map(|v| v.1).unwrap_or("")) {
            if let Ok(decoded) = String::from_utf8(decoded) {
                if let Some((id, secret)) = decoded.split_once(':') {
                    fields.entry("client_id".into()).or_insert(id.into());
                    fields
                        .entry("client_secret".into())
                        .or_insert(secret.into());
                }
            }
        }
    }
    let reply = match control_call(&state, json!({"op":"oauth_token","fields":fields})).await {
        Ok(v) => v,
        Err(_) => {
            return oauth_error(
                StatusCode::SERVICE_UNAVAILABLE,
                "temporarily_unavailable",
                None,
            )
        }
    };
    if reply.get("ok") == Some(&Value::Bool(true)) {
        let mut response = (
            StatusCode::OK,
            Json(reply.get("token").cloned().unwrap_or(json!({}))),
        )
            .into_response();
        // RFC 6749 section 5.1: no cache on the way may keep the tokens.
        response
            .headers_mut()
            .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
        cors(&mut response);
        response
    } else if reply.get("kind").and_then(Value::as_str) == Some("invalid_client") {
        let mut response = oauth_error(StatusCode::UNAUTHORIZED, "invalid_client", None);
        if let Some(Ok(value)) = bearer_challenge(&state).await.map(|text| HeaderValue::from_str(&text)) {
            response.headers_mut().insert(header::WWW_AUTHENTICATE, value);
        }
        response
    } else {
        oauth_error(
            StatusCode::BAD_REQUEST,
            reply
                .get("kind")
                .and_then(Value::as_str)
                .unwrap_or("invalid_request"),
            reply.get("description").and_then(Value::as_str),
        )
    }
}

async fn oauth_revoke(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    if !origin_allowed(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error":"invalid origin"})),
        )
            .into_response();
    }
    let source = client_source(peer, &headers);
    if rate_limited(&state, "revoke", &source, 120, 60) {
        return oauth_error(
            StatusCode::TOO_MANY_REQUESTS,
            "temporarily_unavailable",
            Some("request rate limit exceeded"),
        );
    }
    let token = if header(&headers, "Content-Type").starts_with("application/json") {
        serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|v| v.get("token").and_then(Value::as_str).map(str::to_string))
            .unwrap_or_default()
    } else {
        parse_form(&body).remove("token").unwrap_or_default()
    };
    if control_call(&state, json!({"op":"oauth_revoke","token":token}))
        .await
        .is_err()
    {
        return oauth_error(
            StatusCode::SERVICE_UNAVAILABLE,
            "temporarily_unavailable",
            None,
        );
    }
    let mut response = StatusCode::OK.into_response();
    cors(&mut response);
    response
}

async fn agent_claim(State(state): State<AppState>, headers: HeaderMap, body: Bytes) -> Response {
    agent_request(state, headers, body, "agent_claim").await
}

async fn agent_complete(
    State(state): State<AppState>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    agent_request(state, headers, body, "agent_complete").await
}

async fn agent_request(
    state: AppState,
    headers: HeaderMap,
    body: Bytes,
    operation: &str,
) -> Response {
    if !origin_allowed(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error":"invalid origin"})),
        )
            .into_response();
    }
    if body.len() > 2_000_000 {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(json!({"error":"payload too large"})),
        )
            .into_response();
    }
    let Some(token) = bearer(&headers) else {
        let mut response = StatusCode::UNAUTHORIZED.into_response();
        response.headers_mut().insert(
            header::WWW_AUTHENTICATE,
            HeaderValue::from_static("Bearer realm=\"drlink-agent\""),
        );
        return response;
    };
    let body_value = match serde_json::from_slice::<Value>(&body) {
        Ok(value) if value.is_object() => value,
        _ => {
            return (
                StatusCode::BAD_REQUEST,
                Json(json!({"error":"parse error"})),
            )
                .into_response()
        }
    };
    let reply = match control_call(
        &state,
        json!({"op":operation,"bearer":token,"body":body_value}),
    )
    .await
    {
        Ok(value) => value,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(json!({"error":"control plane unavailable"})),
            )
                .into_response()
        }
    };
    match reply.get("kind").and_then(Value::as_str) {
        Some("unauthorized") => {
            let mut response = StatusCode::UNAUTHORIZED.into_response();
            response.headers_mut().insert(
                header::WWW_AUTHENTICATE,
                HeaderValue::from_static("Bearer realm=\"drlink-agent\""),
            );
            response
        }
        Some("denied") => (
            StatusCode::FORBIDDEN,
            Json(json!({"error":reply.get("description").and_then(Value::as_str).unwrap_or("denied")})),
        )
            .into_response(),
        Some(_) => (StatusCode::BAD_REQUEST, Json(json!({"error":"invalid request"}))).into_response(),
        None if operation == "agent_claim" => (
            StatusCode::OK,
            Json(json!({"jobs":reply.get("jobs").cloned().unwrap_or(json!([]))})),
        )
            .into_response(),
        None => (StatusCode::OK, Json(json!({"ok":true}))).into_response(),
    }
}

/// The answer of a full lane: nothing was sent to the authority, so the caller may repeat it.
fn busy_response(id: &Value) -> Response {
    (
        StatusCode::OK,
        [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
        Json(rpc_error(id, -32001, "busy", Some(json!({"retryable":true,"retry_after_ms":1000})))),
    )
        .into_response()
}

async fn mcp(
    State(state): State<AppState>,
    headers: HeaderMap,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    body: Bytes,
) -> Response {
    if !origin_allowed(&headers) {
        return (
            StatusCode::FORBIDDEN,
            Json(json!({"error":"invalid origin"})),
        )
            .into_response();
    }
    // The preflight lets a page of an allowed origin call; it must be able to read every answer too.
    let mut response = mcp_answer(state, headers, peer, body).await;
    cors(&mut response);
    response
}

async fn mcp_answer(state: AppState, headers: HeaderMap, peer: SocketAddr, body: Bytes) -> Response {
    let source = client_source(peer, &headers);
    let id_hint = Value::Null;
    if body.len() > 2_000_000 {
        return (
            StatusCode::PAYLOAD_TOO_LARGE,
            Json(rpc_error(&id_hint, -32700, "payload too large", None)),
        )
            .into_response();
    }
    // Who asks comes before what is asked, so that the limits also hold for requests that make no sense.
    let bearer = bearer(&headers);
    let key = bearer.map(token_key);
    if refuse_unverified(&state, &source, key.as_deref()) {
        return too_many_requests();
    }
    let auth = match bearer {
        Some(token) => control_call(&state, json!({"op":"authenticate","bearer":token})).await,
        None => Ok(json!({"ok":false})),
    };
    let request_id = || {
        serde_json::from_slice::<Value>(&body).ok().and_then(|v| v.get("id").cloned()).unwrap_or(Value::Null)
    };
    let identity = match auth {
        Err(error) if error == control_transport::BUSY => return busy_response(&request_id()),
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(rpc_error(&request_id(), -32603, "control plane unavailable", None)),
            )
                .into_response()
        }
        Ok(reply) if reply.get("ok") == Some(&Value::Bool(true)) => {
            reply.get("principal").and_then(Value::as_str).unwrap_or_default().to_string()
        }
        Ok(_) => {
            count_failure(&state, &source, key.as_deref());
            return unauthorized_response(&state, &request_id()).await;
        }
    };
    let token = bearer.unwrap_or_default();
    if let Some(key) = key {
        forget(&state, "known", &key);
        count(&state, "known", key, KNOWN_TOKEN_S);
    }
    if count(&state, "identity", identity, 60) > IDENTITY_LIMIT {
        return too_many_requests();
    }
    let request: Value = match serde_json::from_slice(&body) {
        Ok(value) => value,
        Err(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(rpc_error(&id_hint, -32700, "parse error", None)),
            )
                .into_response()
        }
    };
    let Some(object) = request.as_object() else {
        return (
            StatusCode::BAD_REQUEST,
            Json(rpc_error(&id_hint, -32600, "invalid request", None)),
        )
            .into_response();
    };
    let id = object.get("id").cloned().unwrap_or(Value::Null);
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || object.get("method").and_then(Value::as_str).is_none()
    {
        return (
            StatusCode::BAD_REQUEST,
            Json(rpc_error(&id, -32600, "invalid request", None)),
        )
            .into_response();
    }
    let method = object.get("method").and_then(Value::as_str).unwrap_or("");
    let params = object.get("params").and_then(Value::as_object);
    if let Err((status, error)) = validate_protocol(&request, &headers) {
        return (status, Json(error)).into_response();
    }

    let result = match method {
        "initialize" => {
            let requested = params
                .and_then(|p| p.get("protocolVersion"))
                .and_then(Value::as_str);
            let negotiated = requested
                .filter(|v| HANDSHAKE_VERSIONS.contains(v))
                .unwrap_or("2025-11-25");
            Some(rpc_result(
                &id,
                json!({"protocolVersion":negotiated,"capabilities":{"tools":{}},"serverInfo":server_info(),"instructions":INSTRUCTIONS}),
            ))
        }
        // A notification has no answer, not even that it is unknown. A cancelled call goes on
        // to its own time limit; server_job_stop and job_stop end a command.
        name if name.starts_with("notifications/") => return StatusCode::ACCEPTED.into_response(),
        "ping" => Some(if id.is_null() {
            json!({})
        } else {
            rpc_result(&id, json!({"resultType":"complete"}))
        }),
        "server/discover" => Some(rpc_result(
            &id,
            json!({"supportedVersions":[MCP_VERSION],"capabilities":{"tools":{}},"ttlMs":5000,"cacheScope":"private","resultType":"complete","instructions":INSTRUCTIONS}),
        )),
        "tools/list" => match control_call(&state, json!({"op":"describe_tools"})).await {
            Ok(reply) if reply.get("ok") == Some(&Value::Bool(true)) => Some(rpc_result(
                &id,
                json!({"tools":reply.get("tools").cloned().unwrap_or(json!([])),"ttlMs":5000,"cacheScope":"private","resultType":"complete"}),
            )),
            _ => {
                return (
                    StatusCode::SERVICE_UNAVAILABLE,
                    Json(rpc_error(&id, -32603, "control plane unavailable", None)),
                )
                    .into_response()
            }
        },
        "tools/call" => {
            let Some(args) = params else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(rpc_error(&id, -32602, "invalid params", None)),
                )
                    .into_response();
            };
            let Some(name) = args.get("name").and_then(Value::as_str) else {
                return (
                    StatusCode::BAD_REQUEST,
                    Json(rpc_error(&id, -32602, "tool name is required", None)),
                )
                    .into_response();
            };
            let arguments = match args.get("arguments") {
                None | Some(Value::Null) => json!({}),
                Some(Value::Object(given)) => Value::Object(given.clone()),
                Some(_) => {
                    return (
                        StatusCode::BAD_REQUEST,
                        Json(rpc_error(&id, -32602, "arguments must be an object", None)),
                    )
                        .into_response()
                }
            };
            match control_call(
                &state,
                json!({"op":"call_tool","bearer":token,"name":name,"arguments":arguments}),
            )
            .await
            {
                Ok(mut reply) if reply.get("ok") == Some(&Value::Bool(true)) => Some(rpc_result(
                    &id,
                    reply.get_mut("result").map(Value::take).unwrap_or(json!({})),
                )),
                Ok(reply) if reply.get("kind").and_then(Value::as_str) == Some("unauthorized") => {
                    return unauthorized_response(&state, &id).await
                }
                Err(error) if error == control_transport::BUSY => return busy_response(&id),
                Ok(reply) if reply.get("kind").and_then(Value::as_str) == Some("busy") => {
                    Some(rpc_error(
                        &id,
                        -32001,
                        "busy",
                        Some(
                            json!({"retryable":true,"retry_after_ms":reply.get("retry_after_ms").cloned().unwrap_or(json!(1000))}),
                        ),
                    ))
                }
                Ok(reply) if reply.get("kind").and_then(Value::as_str) == Some("internal") => {
                    Some(rpc_error(
                        &id,
                        -32603,
                        "internal error",
                        Some(
                            json!({"correlation_id":reply.get("correlation_id"),"job_id":reply.get("job_id"),"retryable":reply.get("retryable")}),
                        ),
                    ))
                }
                // The control plane has answered, so it is there; it did not accept the call.
                Ok(reply) => Some(rpc_error(
                    &id,
                    -32602,
                    "invalid params",
                    Some(json!({"reason":reply.get("kind")})),
                )),
                Err(_) => {
                    return (
                        StatusCode::SERVICE_UNAVAILABLE,
                        Json(rpc_error(&id, -32603, "control plane unavailable", None)),
                    )
                        .into_response()
                }
            }
        }
        _ => Some(rpc_error(&id, -32601, "Method not found", None)),
    };
    if let Some(result) = result {
        (
            StatusCode::OK,
            [(header::CACHE_CONTROL, HeaderValue::from_static("no-store"))],
            Json(result),
        )
            .into_response()
    } else {
        StatusCode::ACCEPTED.into_response()
    }
}

async fn unauthorized_response(state: &AppState, id: &Value) -> Response {
    let Some(challenge) = bearer_challenge(state).await else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(rpc_error(id, -32603, "control plane unavailable", None)),
        )
            .into_response();
    };
    let mut response = (
        StatusCode::UNAUTHORIZED,
        Json(rpc_error(
            id,
            -32001,
            "unauthorized",
            Some(json!({"_meta":{"mcp/www_authenticate":[challenge]}})),
        )),
    )
        .into_response();
    if let Ok(value) = HeaderValue::from_str(&challenge) {
        response
            .headers_mut()
            .insert(header::WWW_AUTHENTICATE, value);
    }
    response
}

async fn options_cors() -> Response {
    let mut response = StatusCode::NO_CONTENT.into_response();
    cors(&mut response);
    response
}

async fn run_control_adapter(socket: &PathBuf, owner: Option<&owner_watchdog::OwnerWatchdog>) -> Result<Child, String> {
    if socket.exists() {
        return Err(
            "control socket already exists; refusing to attach to an unknown authority".into(),
        );
    }
    let program = env::var("DRLINK_MCP_CONTROL_PROGRAM").unwrap_or_else(|_| {
        let installed = PathBuf::from("/usr/local/lib/drlink/drlink_mcp_control.py");
        if installed.exists() {
            installed.to_string_lossy().into_owned()
        } else {
            "lib/drlink_mcp_control.py".to_string()
        }
    });
    let mut command =
        Command::new(env::var("DRLINK_PYTHON").unwrap_or_else(|_| "/usr/bin/python3".into()));
    command.arg(program).arg("--socket").arg(socket);
    if let Ok(root) = env::var("DRLINK_MCP_ROOT") {
        command.arg("--root").arg(root);
    }
    if let Some(owner) = owner {
        command.arg("--native-owner-unit").arg(owner.unit())
            .arg("--native-owner-pid").arg(std::process::id().to_string())
            .env_remove("NOTIFY_SOCKET");
    }
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    let child = command
        .spawn()
        .map_err(|_| "cannot start local control adapter".to_string())?;
    for _ in 0..100 {
        if socket.exists() {
            return Ok(child);
        }
        sleep(Duration::from_millis(50)).await;
    }
    terminate_child(child).await;
    Err("local control adapter did not create its socket".into())
}

fn control_socket_identity(socket: &PathBuf) -> Option<(u64, u64)> {
    let metadata = std::fs::symlink_metadata(socket).ok()?;
    metadata
        .file_type()
        .is_socket()
        .then_some((metadata.dev(), metadata.ino()))
}

fn remove_owned_control_socket(socket: &PathBuf, identity: Option<(u64, u64)>) {
    let Some(identity) = identity else { return };
    if control_socket_identity(socket) == Some(identity) {
        let _ = std::fs::remove_file(socket);
    }
}

fn main() {
    let args: Vec<_> = env::args_os().skip(1).collect();
    if args.len()==1 && args[0]=="--file-worker-v1" {
        std::process::exit(file_worker::run());
    }
    if !args.is_empty() {
        eprintln!("unsupported native MCP server arguments");
        std::process::exit(2);
    }
    run_server();
}

#[tokio::main]
async fn run_server() {
    let listen = env::var("DRLINK_MCP_LISTEN").unwrap_or_else(|_| "127.0.0.1".into());
    let port = env::var("DRLINK_MCP_PORT")
        .ok()
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(6103);
    let socket = PathBuf::from(
        env::var("DRLINK_MCP_CONTROL_SOCKET")
            .unwrap_or_else(|_| "/run/drlink-mcp-control/mcp-control.sock".into()),
    );
    let mut owner = match owner_watchdog::OwnerWatchdog::from_environment() {
        Ok(owner) => owner,
        Err(error) => {
            eprintln!("DRLink MCP owner configuration failed: {error}");
            std::process::exit(1);
        }
    };
    let mut child = match run_control_adapter(&socket, owner.as_ref()).await {
        Ok(child) => child,
        Err(error) => {
            eprintln!("DRLink MCP startup failed: {error}");
            std::process::exit(1);
        }
    };
    let socket_identity = control_socket_identity(&socket);
    let bootstrap = AppState {
        control: ControlTransport::new(socket.clone()),
        rates: Arc::new(Mutex::new(HashMap::new())),
        metadata: PublicReply::default(),
        health: PublicReply::default(),
    };
    let has_address = match control_call(&bootstrap, json!({"op":"oauth_metadata"})).await {
        Ok(reply) if reply.get("ok") == Some(&Value::Bool(true)) => reported_base(&reply).is_some(),
        _ => {
            eprintln!("DRLink MCP startup failed: control authority metadata unavailable");
            terminate_child(child).await;
            remove_owned_control_socket(&socket, socket_identity);
            std::process::exit(1);
        }
    };
    if !has_address {
        eprintln!("DRLink MCP startup failed: public OAuth issuer is empty");
        terminate_child(child).await;
        remove_owned_control_socket(&socket, socket_identity);
        std::process::exit(1);
    }
    let listener = match bind_listener(&listen, port).await {
        Ok(listener) => listener,
        Err(error) => {
            eprintln!("DRLink MCP startup failed: {error}");
            terminate_child(child).await;
            remove_owned_control_socket(&socket, socket_identity);
            std::process::exit(1);
        }
    };
    let child_pid = child.id().unwrap_or(0);
    tokio::spawn(async {
        shutdown_signal().await;
        STOPPING.store(true, Ordering::SeqCst);
    });
    if let Err(error) = drop_privileges() {
        eprintln!("DRLink MCP startup failed: {error}");
        terminate_child(child).await;
        remove_owned_control_socket(&socket, socket_identity);
        std::process::exit(1);
    }
    if let Some(watchdog) = owner.as_mut() {
        if let Err(error) = watchdog.activate(&bootstrap.control, child_pid).await {
            eprintln!("DRLink MCP native owner startup failed: {error}");
            terminate_child(child).await;
            remove_owned_control_socket(&socket, socket_identity);
            std::process::exit(1);
        }
    }
    let server_result = tokio::select! {
        result = serve(listener, socket.clone()) => result,
        result = owner_watchdog::maintain(owner, &bootstrap.control, child_pid) => result,
        status = child.wait() => Err(match status {
            Ok(status) => format!("local control adapter exited unexpectedly ({status})"),
            Err(_) => "local control adapter could not be monitored".to_string(),
        }),
    };
    // A stop reaches the control adapter as well. That it ends, or no longer proves itself, is then right.
    if server_result.is_err() && !STOPPING.load(Ordering::SeqCst) {
        sleep(Duration::from_millis(300)).await; // both get the signal; the other one may be faster
    }
    let server_result = if STOPPING.load(Ordering::SeqCst) { Ok(()) } else { server_result };
    if let Err(error) = server_result {
        eprintln!("DRLink MCP server failed: {error}");
        terminate_child(child).await;
        remove_owned_control_socket(&socket, socket_identity);
        std::process::exit(1);
    }
    terminate_child(child).await;
    remove_owned_control_socket(&socket, socket_identity);
}

/// The local control authority keeps running as root; from here on this
/// process, which reads what the network sends, has no privilege left.
fn drop_privileges() -> Result<(), String> {
    let Ok(name) = env::var("DRLINK_MCP_RUN_AS") else { return Ok(()) };
    let account = std::ffi::CString::new(name.clone()).map_err(|_| "invalid service account".to_string())?;
    // Safety: single call on one thread at startup; the record is copied at once.
    let (uid, gid) = unsafe {
        let record = libc::getpwnam(account.as_ptr());
        if record.is_null() {
            return Err(format!("system account {name} is missing; run the Server update again"));
        }
        ((*record).pw_uid, (*record).pw_gid)
    };
    if uid == 0 || gid == 0 {
        return Err(format!("system account {name} must not be root"));
    }
    // Safety: plain system calls; glibc applies the change to every thread.
    let changed = unsafe {
        libc::setgroups(0, std::ptr::null()) == 0
            && libc::setgid(gid) == 0
            && libc::setuid(uid) == 0
            && libc::setuid(0) != 0
            && libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) == 0
    };
    if changed { Ok(()) } else { Err("cannot give up root".into()) }
}

async fn bind_listener(listen: &str, port: u16) -> Result<TcpListener, String> {
    let address: SocketAddr = format!("{}:{}", listen, port)
        .parse()
        .map_err(|_| "invalid listen address".to_string())?;
    TcpListener::bind(address).await.map_err(|_| "cannot bind MCP listener".to_string())
}

async fn serve(listener: TcpListener, socket: PathBuf) -> Result<(), String> {
    let state = AppState {
        control: ControlTransport::new(socket),
        rates: Arc::new(Mutex::new(HashMap::new())),
        metadata: PublicReply::default(),
        health: PublicReply::default(),
    };
    let app = Router::new()
        .route("/healthz", get(health))
        .route("/health", get(health))
        .route(
            "/.well-known/oauth-protected-resource",
            get(oauth_metadata).options(options_cors),
        )
        .route(
            "/.well-known/oauth-protected-resource/mcp",
            get(oauth_metadata).options(options_cors),
        )
        .route(
            "/.well-known/oauth-authorization-server",
            get(oauth_metadata).options(options_cors),
        )
        .route(
            "/oauth/authorize",
            get(oauth_authorize).options(options_cors),
        )
        .route("/oauth/continue", get(oauth_continue).options(options_cors))
        .route(
            "/oauth/register",
            post(oauth_register).options(options_cors),
        )
        .route("/register", post(oauth_register).options(options_cors))
        .route("/oauth/token", post(oauth_token).options(options_cors))
        .route("/oauth/revoke", post(oauth_revoke).options(options_cors))
        .route("/agent/v1/claim", post(agent_claim))
        .route("/agent/v1/complete", post(agent_complete))
        .route(
            "/mcp",
            post(mcp).options(options_cors).delete(|| async {
                (
                    StatusCode::METHOD_NOT_ALLOWED,
                    [(header::ALLOW, "GET, POST")],
                )
            }),
        )
        .layer(DefaultBodyLimit::max(2_000_000))
        .layer(axum::middleware::map_response(tell_when))
        .with_state(state);
    axum::Server::from_tcp(
        listener
            .into_std()
            .map_err(|_| "cannot convert listener".to_string())?,
    )
    .map_err(|_| "cannot start HTTP server".to_string())?
    .serve(app.into_make_service_with_connect_info::<SocketAddr>())
    .with_graceful_shutdown(shutdown_signal())
    .await
    .map_err(|_| "HTTP server stopped".to_string())
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut terminate =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("install SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {},
            _ = terminate.recv() => {},
        }
    }
    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
    }
}

async fn terminate_child(mut child: Child) {
    if let Some(pid) = child.id() {
        unsafe {
            if libc::kill(pid as libc::pid_t, libc::SIGTERM) != 0 {
                // It runs as root and this process no longer does. It stops by
                // itself when its owner is gone, and with the service.
                return;
            }
        }
        if tokio::time::timeout(Duration::from_secs(5), child.wait())
            .await
            .is_ok()
        {
            return;
        }
    }
    let _ = child.kill().await;
    let _ = child.wait().await;
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderName;

    fn modern_headers(method: &str, name: Option<&str>) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static("mcp-protocol-version"),
            HeaderValue::from_static(MCP_VERSION),
        );
        headers.insert(
            HeaderName::from_static("mcp-method"),
            HeaderValue::from_str(method).unwrap(),
        );
        if let Some(name) = name {
            headers.insert(
                HeaderName::from_static("mcp-name"),
                HeaderValue::from_str(name).unwrap(),
            );
        }
        headers
    }

    #[test]
    fn classic_initialize_negotiates_supported_versions() {
        let body = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}});
        assert!(validate_protocol(&body, &HeaderMap::new()).is_ok());
    }

    #[test]
    fn a_classic_request_may_leave_params_out() {
        let body = json!({"jsonrpc":"2.0","id":2,"method":"tools/list"});
        assert!(validate_protocol(&body, &HeaderMap::new()).is_ok());
        for version in HANDSHAKE_VERSIONS {
            let headers = forwarded("mcp-protocol-version", version);
            assert!(validate_protocol(&body, &headers).is_ok(), "{version}");
        }
        for version in [MCP_VERSION, "future"] {
            let headers = forwarded("mcp-protocol-version", version);
            assert!(validate_protocol(&body, &headers).is_err(), "{version}");
        }
        for params in [json!(null), json!([]), json!("x")] {
            let body = json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":params});
            assert!(validate_protocol(&body, &HeaderMap::new()).is_err());
        }
    }

    #[test]
    fn modern_call_requires_all_headers_and_envelope() {
        let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ping","_meta":{(PROTOCOL_VERSION_META):MCP_VERSION,(CLIENT_CAPS_META):{}}}});
        assert!(validate_protocol(&body, &modern_headers("tools/call", Some("ping"))).is_ok());
        assert!(validate_protocol(&body, &modern_headers("tools/list", Some("ping"))).is_err());
        assert!(validate_protocol(&body, &modern_headers("tools/call", None)).is_err());
    }

    #[test]
    fn unsupported_modern_version_fails_closed() {
        let body = json!({"jsonrpc":"2.0","id":1,"method":"tools/list","params":{"_meta":{(PROTOCOL_VERSION_META):"future","io.modelcontextprotocol/clientCapabilities":{}}}});
        let headers = modern_headers("tools/list", None);
        assert!(validate_protocol(&body, &headers).is_err());
    }

    fn peer(addr: &str) -> SocketAddr {
        format!("{addr}:443")
            .parse()
            .unwrap_or_else(|_| format!("[{addr}]:443").parse().unwrap())
    }

    fn forwarded(name: &'static str, value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            HeaderName::from_static(name),
            HeaderValue::from_str(value).unwrap(),
        );
        headers
    }

    #[test]
    fn client_source_ignores_attacker_supplied_leading_hops() {
        let headers = forwarded("x-forwarded-for", "127.0.0.1, 203.0.113.9");
        assert_eq!(client_source(peer("127.0.0.1"), &headers), "203.0.113.9");
        let headers = forwarded("x-forwarded-for", "198.51.100.1, 203.0.113.9");
        let other = forwarded("x-forwarded-for", "198.51.100.2, 203.0.113.9");
        assert_eq!(
            client_source(peer("127.0.0.1"), &headers),
            client_source(peer("127.0.0.1"), &other)
        );
    }

    #[test]
    fn client_source_skips_trusted_loopback_hops_from_the_right() {
        let headers = forwarded(
            "x-forwarded-for",
            "198.51.100.7, 203.0.113.9, ::ffff:127.0.0.1, ::1",
        );
        assert_eq!(client_source(peer("::1"), &headers), "203.0.113.9");
    }

    #[test]
    fn client_source_fails_closed_for_unparseable_or_all_loopback_chains() {
        let bad = forwarded("x-forwarded-for", "203.0.113.9, garbage");
        assert_eq!(client_source(peer("127.0.0.1"), &bad), "127.0.0.1");
        let loopback = forwarded("x-forwarded-for", "127.0.0.1, ::1");
        assert_eq!(client_source(peer("127.0.0.1"), &loopback), "127.0.0.1");
    }

    #[test]
    fn client_source_ignores_forwarding_headers_from_a_non_loopback_peer() {
        let headers = forwarded("x-forwarded-for", "127.0.0.1");
        assert_eq!(
            client_source(peer("198.51.100.23"), &headers),
            "198.51.100.23"
        );
    }

    #[test]
    fn oauth_control_call_receives_every_proxy_identity_header() {
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("x-forwarded-for", "127.0.0.1"),
            ("x-real-ip", "127.0.0.1"),
            ("forwarded", "for=127.0.0.1"),
            ("cf-connecting-ip", "127.0.0.1"),
            ("true-client-ip", "127.0.0.1"),
        ] {
            headers.insert(
                HeaderName::from_static(name),
                HeaderValue::from_static(value),
            );
        }
        let map = forwarded_header_map(&headers);
        for name in [
            "X-Forwarded-For",
            "X-Real-IP",
            "Forwarded",
            "CF-Connecting-IP",
            "True-Client-IP",
        ] {
            assert!(
                map.contains_key(name),
                "{name} must reach the control plane"
            );
        }
        assert!(forwarded_header_map(&HeaderMap::new()).is_empty());
    }

    fn limiter_state() -> AppState {
        AppState {
            control: ControlTransport::new(PathBuf::from("/nonexistent")),
            rates: Arc::new(Mutex::new(HashMap::new())),
            metadata: PublicReply::default(),
            health: PublicReply::default(),
        }
    }

    #[tokio::test]
    async fn requests_without_a_token_ask_the_control_plane_once() {
        use std::sync::atomic::AtomicUsize;
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let path = env::temp_dir().join(format!("drlink-public-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let asked = Arc::new(AtomicUsize::new(0));
        let count = asked.clone();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::SeqCst);
                sleep(Duration::from_millis(50)).await;
                let mut request = Vec::new();
                stream.read_to_end(&mut request).await.unwrap();
                stream.write_all(b"{\"ok\":true}\n").await.unwrap();
            }
        });
        let control = ControlTransport::new(path.clone());
        let public = PublicReply::default();
        let calls: Vec<_> = (0..100)
            .map(|_| {
                let (control, public) = (control.clone(), public.clone());
                tokio::spawn(async move { public.get(&control, "health").await })
            })
            .collect();
        for call in calls {
            assert!(call.await.unwrap().is_ok());
        }
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        std::fs::remove_file(&path).unwrap();
    }

    /// A control plane that knows the tokens "a..." and "b..." and counts how often it is asked about a caller.
    fn limiter_control(name: &str) -> (AppState, Arc<std::sync::atomic::AtomicUsize>, Arc<AtomicBool>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let path = env::temp_dir().join(format!("drlink-{name}-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = tokio::net::UnixListener::bind(&path).unwrap();
        let asked = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let revoked = Arc::new(AtomicBool::new(false));
        let (count, gone) = (asked.clone(), revoked.clone());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let gone = gone.load(Ordering::SeqCst);
                let count = count.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    stream.read_to_end(&mut request).await.unwrap();
                    let request: Value = serde_json::from_slice(&request).unwrap();
                    if request["op"] == "oauth_metadata" {
                        // For the challenge, once a second for everybody (PublicReply): no question about a caller.
                        stream.write_all(b"{\"ok\":true,\"base\":\"https://mcp.example.com\"}\n").await.unwrap();
                        return;
                    }
                    count.fetch_add(1, Ordering::SeqCst);
                    let token = request["bearer"].as_str().unwrap_or_default();
                    let reply = match token.chars().next() {
                        Some('a') if !gone => json!({"ok":true,"principal":"alpha"}),
                        Some('b') => json!({"ok":true,"principal":"beta"}),
                        _ => json!({"ok":false,"kind":"unauthorized"}),
                    };
                    stream.write_all(format!("{reply}\n").as_bytes()).await.unwrap();
                });
            }
        });
        let state = AppState { control: ControlTransport::new(path), ..limiter_state() };
        (state, asked, revoked)
    }

    async fn ask(state: &AppState, address: &str, token: Option<&str>) -> u16 {
        let mut headers = HeaderMap::new();
        headers.insert("X-Forwarded-For", address.parse().unwrap());
        if let Some(token) = token {
            headers.insert("Authorization", format!("Bearer {token}").parse().unwrap());
        }
        let body = Bytes::from_static(br#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}"#);
        let peer = "127.0.0.1:40000".parse().unwrap();
        mcp_answer(state.clone(), headers, peer, body).await.status().as_u16()
    }

    #[tokio::test]
    async fn identities_behind_one_address_do_not_share_a_limit() {
        let (state, _, _) = limiter_control("nat");
        for i in 0..IDENTITY_LIMIT {
            // One identity counts as one, whatever its tokens and addresses are.
            let (address, token) = (if i % 2 == 0 { "203.0.113.9" } else { "198.51.100.9" }, if i % 3 == 0 { "a1" } else { "a2" });
            assert_eq!(ask(&state, address, Some(token)).await, 200, "{i}");
        }
        assert_eq!(ask(&state, "203.0.113.9", Some("a1")).await, 429);
        assert_eq!(ask(&state, "192.0.2.77", Some("a3")).await, 429, "another address and token of the same identity");
        for _ in 0..200 {
            assert_eq!(ask(&state, "203.0.113.9", Some("b1")).await, 200, "another identity at the same address");
        }
    }

    #[tokio::test]
    async fn failures_at_one_address_do_not_stop_the_others_there() {
        let (state, asked, revoked) = limiter_control("fail");
        assert_eq!(ask(&state, "203.0.113.9", Some("a1")).await, 200);
        // One client that repeats an expired token is stopped, and only it.
        for _ in 0..FAILURE_LIMIT {
            assert_eq!(ask(&state, "203.0.113.9", Some("expired")).await, 401);
        }
        let before = asked.load(Ordering::SeqCst);
        assert_eq!(ask(&state, "203.0.113.9", Some("expired")).await, 429);
        assert_eq!(asked.load(Ordering::SeqCst), before, "refused without the control plane");
        assert_eq!(ask(&state, "203.0.113.9", Some("b-new")).await, 200, "a new sign-in at that address");
        // Many different bad tokens close the address for tokens nobody knows, not for the known ones.
        for i in 1..FAILURE_LIMIT {
            assert_eq!(ask(&state, "203.0.113.9", Some(&format!("guess-{i}"))).await, 401);
        }
        let before = asked.load(Ordering::SeqCst);
        assert_eq!(ask(&state, "203.0.113.9", Some("guess-more")).await, 429);
        assert_eq!(ask(&state, "203.0.113.9", None).await, 429);
        assert_eq!(asked.load(Ordering::SeqCst), before);
        assert_eq!(ask(&state, "203.0.113.9", Some("a1")).await, 200);
        assert_eq!(ask(&state, "203.0.113.10", Some("a4")).await, 200, "another address");
        // Known is no authentication: a revoked token fails at once, and its limit is that of a bad one.
        revoked.store(true, Ordering::SeqCst);
        assert_eq!(ask(&state, "203.0.113.10", Some("a4")).await, 401);
        assert_eq!(ask(&state, "203.0.113.9", Some("a1")).await, 401);
        assert_eq!(ask(&state, "203.0.113.9", Some("a1")).await, 429);
    }

    #[tokio::test]
    async fn unverified_and_senseless_requests_stay_limited() {
        let (state, asked, _) = limiter_control("flood");
        for _ in 0..FAILURE_LIMIT {
            assert_eq!(ask(&state, "203.0.113.9", None).await, 401);
        }
        assert_eq!(ask(&state, "203.0.113.9", None).await, 429);
        assert_eq!(asked.load(Ordering::SeqCst), 0, "no token, no question");
        let calls: Vec<_> = (0..400)
            .map(|i| {
                let state = state.clone();
                tokio::spawn(async move { ask(&state, "198.51.100.9", Some(&format!("x{i}"))).await })
            })
            .collect();
        let mut refused = 0;
        for call in calls {
            refused += u32::from(call.await.unwrap() == 429);
        }
        assert!(refused >= 400 - UNVERIFIED_LIMIT, "{refused}");
        assert!(asked.load(Ordering::SeqCst) <= UNVERIFIED_LIMIT as usize);
        // A request that makes no sense counts like any other.
        let mut headers = HeaderMap::new();
        headers.insert("X-Forwarded-For", "192.0.2.5".parse().unwrap());
        let peer: SocketAddr = "127.0.0.1:40000".parse().unwrap();
        for i in 0..=FAILURE_LIMIT {
            let status = mcp_answer(state.clone(), headers.clone(), peer, Bytes::from_static(b"{")).await.status().as_u16();
            assert_eq!(status, if i < FAILURE_LIMIT { 401 } else { 429 });
        }
    }

    fn unix_now() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    }

    /// Seed a limiter entry that started `age_s` seconds ago.
    fn seed_entry(state: &AppState, key: &str, age_s: u64, count: u32, window_s: u64) {
        let (bucket, source) = key.split_once(':').unwrap();
        state.rates.lock().unwrap().entry(bucket.into()).or_default().insert(
            source.to_string(),
            (unix_now().saturating_sub(age_s), count, window_s),
        );
    }

    fn fill_table(state: &AppState, age_s: u64) {
        for i in 0..RATE_TABLE_MAX {
            seed_entry(state, &format!("authorize:198.51.100.{i}"), age_s, 1, 60);
        }
    }

    #[test]
    fn rate_limit_counts_within_one_window() {
        let state = limiter_state();
        for _ in 0..3 {
            assert!(!rate_limited(&state, "token", "203.0.113.9", 3, 60));
        }
        assert!(rate_limited(&state, "token", "203.0.113.9", 3, 60));
        assert!(!rate_limited(&state, "token", "203.0.113.10", 3, 60));
    }

    #[test]
    fn expired_windows_do_not_keep_a_full_table_closed() {
        let state = limiter_state();
        fill_table(&state, 120);
        assert!(!rate_limited(&state, "authorize", "203.0.113.9", 12, 60));
    }

    #[test]
    fn many_live_sources_do_not_shut_out_a_new_one() {
        let state = limiter_state();
        fill_table(&state, 10);
        seed_entry(&state, "authorize:198.51.100.7", 30, 12, 60);
        for _ in 0..12 {
            assert!(!rate_limited(&state, "authorize", "203.0.113.9", 12, 60));
        }
        assert!(rate_limited(&state, "authorize", "203.0.113.9", 12, 60));
        assert!(!rate_limited(&state, "token", "203.0.113.9", 12, 60), "each purpose has its own table");
        let rates = state.rates.lock().unwrap();
        assert_eq!(rates["authorize"].len(), 4096);
        assert!(!rates["authorize"].contains_key("198.51.100.7"), "the oldest made room");
    }

    #[test]
    fn addresses_of_one_ipv6_network_count_together() {
        let state = limiter_state();
        for i in 0..3 {
            assert!(!rate_limited(&state, "token", &format!("2001:db8:1:2::{i:x}"), 3, 60));
        }
        assert!(rate_limited(&state, "token", "2001:db8:1:2:ffff::1", 3, 60));
        assert!(!rate_limited(&state, "token", "2001:db8:1:3::1", 3, 60));
        assert_eq!(state.rates.lock().unwrap()["token"].len(), 2);
    }

    #[test]
    fn a_tracked_source_keeps_its_own_limit_when_the_table_is_full() {
        let state = limiter_state();
        for i in 0..4095 {
            seed_entry(&state, &format!("authorize:198.51.100.{i}"), 0, 1, 60);
        }
        seed_entry(&state, "authorize:203.0.113.9", 0, 1, 60);
        for _ in 0..11 {
            assert!(!rate_limited(&state, "authorize", "203.0.113.9", 12, 60));
        }
        assert!(rate_limited(&state, "authorize", "203.0.113.9", 12, 60));
        assert_eq!(state.rates.lock().unwrap()["authorize"].len(), 4096);
    }

    #[test]
    fn eviction_honours_each_entrys_own_window() {
        let state = limiter_state();
        for i in 0..4095 {
            seed_entry(&state, &format!("slow:198.51.100.{i}"), 120, 1, 60);
        }
        seed_entry(&state, "slow:203.0.113.5", 120, 99, 3600);
        assert!(!rate_limited(&state, "slow", "203.0.113.9", 12, 60));
        assert!(state.rates.lock().unwrap()["slow"].contains_key("203.0.113.5"));
    }
}
