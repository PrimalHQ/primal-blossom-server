use axum::extract::{Query, RawBody};
use axum::body::HttpBody;
pub use axum::{
    extract::{Extension, Path},
    http::{header, Response, StatusCode},
    routing::{options, get, put, post},
    Router,
};
pub use axum::{
    body::Bytes,
    response::IntoResponse,
    Json,
};

pub use tower_http::trace::{DefaultMakeSpan, DefaultOnResponse, TraceLayer};
pub use tracing_subscriber::{EnvFilter, fmt, layer::SubscriberExt, util::SubscriberInitExt};
pub use std::sync::Arc;

pub use std::env;

pub use hex::FromHex;
pub use sqlx::PgPool;
pub use sqlx::pool::PoolOptions;

pub use hex;
pub use sha2::Digest;

pub use std::str::FromStr;

pub use nostr_sdk::prelude::{PublicKey, Event, JsonUtil};

pub use serde_json::Value;
pub use serde_json::json;

pub use clap::{Parser, Subcommand};

pub use dashmap::DashMap;

// ------------------ log ---------------------

pub fn log(s: String) {
    // return;
    println!("{} [{}]  {}", 
        chrono::Local::now().format("%Y-%m-%d %H:%M:%S.%6f"), 
        std::process::id(), 
        s);
}

#[macro_export]
macro_rules! log {
    // match: log!( "foo" )
    ($msg:expr) => {
        $crate::log(strip_ansi_escapes::strip_str(format!($msg)))
    };
    // match: log!( "foo {} {}", a, b )
    ($fmt:expr, $($arg:tt)+) => {
        $crate::log(strip_ansi_escapes::strip_str(format!($fmt, $($arg)+)))
    };
}

pub fn logerr<T>(e: T)
where
    T: std::fmt::Debug,
{
    log!("{e:?}");
}

pub fn loge<T, R>(res: R) -> impl Fn(T) -> R
where
    T: std::fmt::Debug,
    R: std::clone::Clone
{
    move |e: T| {
        log!("{e:?}");
        res.clone()
    }
}

pub trait ResultLogErr<T, E, R> {
    fn map_log_err(self, r: R) -> Result<T, R>;
}

impl<T, E, R> ResultLogErr<T, E, R> for Result<T, E>
where
    E: std::fmt::Debug + std::fmt::Display,
    R: std::clone::Clone
{
    fn map_log_err(self, r: R) -> Result<T, R> {
        self.map_err(|e| {
            log!("{e:?}");
            r
        })
    }
}

// ------------------ cli ---------------------

#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
pub struct Cli {
    #[arg(long)]
    pub config_file: Option<String>,

    #[command(subcommand)]
    pub command: Option<Commands>,
}

#[derive(Subcommand, Debug)]
pub enum Commands {
    #[command(about = "start the server")]
    Serve {
    },
    #[command(about = "strip metadata")]
    Strip {
    },
}

// ------------------ main ---------------------

use serde::Deserialize;

#[derive(Debug,Clone,Deserialize)]
pub struct Config {
    pub port: u16,
    pub base_url: String,
    pub media_server_url: String,
    pub proxy: Option<String>,
    pub binary_data_cache_dir: String,
    pub cache_database_url: String,
    pub membership_database_url: String,
    pub log_database_url: Option<String>,
    pub local_storages: HashMap<String, String>,
    pub sandboxing: bool,
    pub tempdir: String,
    // Log every read request (OPTIONS, HEAD, GET, list) with its user agent. Off by default: at
    // production traffic that is ~2 GB of log a day; uploads, deletes and errors are always logged.
    #[serde(default)]
    pub log_reads: bool,
    // SSH fallback: when a host-local file is missing from local disk, pull it from
    // this host via `ssh <host> cat <remote_base><relpath>`, verify sha256, and stream it.
    // Disabled unless both host and remote_base are set.
    pub ssh_fallback_host: Option<String>,         // e.g. "blob-archive"
    pub ssh_fallback_remote_base: Option<String>,  // e.g. "/srv/blobs"
    pub ssh_fallback_timeout_secs: Option<u64>,    // default 300
    // The node-local directory that media.primal.net serves from on this host (the
    // nginx docroot for media_server_url). Used to decide redirect-vs-ssh-serve: if a
    // file is present here the 302 redirect works, otherwise we SSH-serve it. Cross-node
    // mounts in `local_storages` are intentionally NOT consulted. If unset, falls back to
    // checking all `local_storages` (which may misfire on cross-mounts). e.g. "/mnt/st1/var/www"
    pub media_serving_dir: Option<String>,
    // Largest body PUT /upload and /media accept, and largest blob PUT /mirror fetches, in bytes.
    // Default: 10 GiB.
    pub max_upload_bytes: Option<u64>,
    // Upper bound for the body bytes of all PUT requests in flight at one time (received bodies and
    // mirrored blobs; they sit in temp files under `tempdir` until their request ends). A request
    // takes its share when it is accepted, by its Content-Length, or piece by piece when it has none;
    // one that finds no room waits a few seconds and is then answered 503 with Retry-After.
    // Default: 8 GiB; never less than max_upload_bytes, so that one upload of the maximum size
    // always fits.
    pub max_inflight_upload_bytes: Option<u64>,
}

pub const DEFAULT_MAX_UPLOAD_BYTES: u64 = 10*1024*1024*1024;
pub const DEFAULT_MAX_INFLIGHT_UPLOAD_BYTES: u64 = 8*1024*1024*1024;
// the body of PUT /mirror is a small JSON object
pub const MAX_MIRROR_REQUEST_BYTES: u64 = 64*1024;
// how long a request waits for room in the in-flight budget, and the Retry-After of its 503
pub const INFLIGHT_WAIT_SECS: u64 = 5;
// how long the rest of a request body is read and thrown away after an answer that did not wait for it
pub const DISCARD_BODY_SECS: u64 = 5;

impl Config {
    pub fn max_upload_bytes(&self) -> u64 {
        self.max_upload_bytes.unwrap_or(DEFAULT_MAX_UPLOAD_BYTES)
    }

    pub fn max_inflight_upload_bytes(&self) -> u64 {
        self.max_inflight_upload_bytes.unwrap_or(DEFAULT_MAX_INFLIGHT_UPLOAD_BYTES).max(self.max_upload_bytes())
    }
}

#[derive(Debug,Clone)]
pub struct State {
    pub cache_pool: PgPool,
    pub membership_pool: PgPool,
    pub log_pool: Option<PgPool>,
    pub exiftool_path: OsString,
    pub ffmpeg_path: OsString,
    pub cache: Arc<DashMap<Vec<u8>, Option<Upload>>>,
    pub hostname: String,
    pub inflight_upload_bytes: Arc<InflightBudget>,
}

// The process-wide budget of Config::max_inflight_upload_bytes, in permits of INFLIGHT_UNIT bytes.
#[derive(Debug)]
pub struct InflightBudget {
    permits: tokio::sync::Semaphore,
    wait: Duration,
}

pub const INFLIGHT_UNIT: u64 = 1024;

impl InflightBudget {
    pub fn new(bytes: u64, wait: Duration) -> Self {
        let permits = bytes.div_ceil(INFLIGHT_UNIT).min(u32::MAX as u64) as usize;
        InflightBudget { permits: tokio::sync::Semaphore::new(permits), wait }
    }
}

// What one request holds of the budget; given back when the request ends, whichever way (drop).
pub struct InflightBytes {
    budget: Arc<InflightBudget>,
    held: u64,      // permits
    received: u64,  // bytes
}

impl InflightBytes {
    pub fn new(state: &State) -> Self {
        InflightBytes { budget: state.inflight_upload_bytes.clone(), held: 0, received: 0 }
    }

    // Room for a body of `bytes` in all, taken before any of it is read (its announced length): the
    // requests that are let in can then finish, and one that cannot be let in learns it before it
    // sends its body.
    pub async fn reserve(&mut self, bytes: u64) -> Result<(), (StatusCode, String)> {
        let permits = bytes.div_ceil(INFLIGHT_UNIT);
        if permits > self.held {
            let more = (permits - self.held).min(u32::MAX as u64) as u32;
            match tokio::time::timeout(self.budget.wait, self.budget.permits.acquire_many(more)).await {
                Ok(Ok(permit)) => {
                    permit.forget();
                    self.held += more as u64;
                }
                _ => return Err((StatusCode::SERVICE_UNAVAILABLE, "too many uploads in progress, try again later".to_string())),
            }
        }
        Ok(())
    }

    // `bytes` more of the body have arrived: room for them, unless it was reserved before.
    pub async fn received(&mut self, bytes: u64) -> Result<(), (StatusCode, String)> {
        self.received += bytes;
        self.reserve(self.received).await
    }
}

impl Drop for InflightBytes {
    fn drop(&mut self) {
        self.budget.permits.add_permits(self.held as usize);
    }
}

use std::future::Future;

pub async fn main_1<H, Fut>(my_main: H) -> anyhow::Result<()>
where
  H: Fn(Config, State, Cli) -> Fut + Send + Sync + 'static,
  Fut: Future<Output = anyhow::Result<()>> + Send + 'static,
{
    let cli = Cli::parse();

    let config_file = cli.config_file.clone().or(env::var("CONFIG_FILE").ok()).expect("config file is required");
    let config_str = tokio::fs::read_to_string(config_file).await.expect("config file read error");
    let config: Config = serde_json::from_str(&config_str).expect("config file parse error");

    let state = State {
        cache_pool: PoolOptions::new()
            .max_connections(10)
            .min_connections(1)
            .connect(&config.cache_database_url).await?,
        membership_pool: PoolOptions::new()
            .max_connections(10)
            .min_connections(1)
            .connect(&config.membership_database_url).await?,
        // log_pool: None,
        log_pool: if let Some(db_url) = &config.log_database_url {
            Some(PoolOptions::new()
            .max_connections(10)
            .min_connections(1)
            .connect(&db_url).await?)
        } else { None },
        exiftool_path: get_program_path("exiftool").await,
        ffmpeg_path:   get_program_path("ffmpeg").await,
        cache: Arc::new(DashMap::new()),
        hostname: hostname::get()?.to_string_lossy().into_owned(),
        inflight_upload_bytes: Arc::new(InflightBudget::new(config.max_inflight_upload_bytes(), Duration::from_secs(INFLIGHT_WAIT_SECS))),
    };

    my_main(config, state, cli).await
}

async fn get_program_path(program_name: &str) -> OsString {
    let path = which::which(program_name).unwrap();
    let path = fs::read_link(&path).await.unwrap_or_else(|_| path.into());
    OsString::from(path.to_string_lossy().into_owned())
}

pub fn parse_sha256_from_path(path: &str) -> Result<Vec<u8>, (StatusCode, String)> {
    let id_ext = path.trim_start_matches('/');
    let id = if let Some(idx) = id_ext.find('.') {
        &id_ext[..idx]
    } else {
        id_ext
    };
    match hex::decode(id) {
        Ok(sha256) => Ok(sha256),
        Err(_) => Err((StatusCode::BAD_REQUEST, "invalid sha256".to_string())),
    }
}

#[derive(sqlx::FromRow)]
#[derive(Debug)]
pub struct BlobRecord {
    media_url: String,
    content_type: String,
    size: i64,
}

pub async fn extract_blob_record(state: &State, path: &str) -> Result<Option<BlobRecord>, (StatusCode, String)> {
    let sha256 = parse_sha256_from_path(path)?;

    let b = find_blob(state, sha256).await?;

    if let Some(b) = b {
        return Ok(Some(BlobRecord {
            media_url: b.media_url,
            content_type: b.mimetype,
            size: b.size,
        }));
    }

    Err((StatusCode::NOT_FOUND, "not found".to_string()))
}

fn decode_b64(s: &str) -> Result<Vec<u8>, base64::DecodeError> {
    base64::Engine::decode(&base64::engine::general_purpose::STANDARD, s)
}

pub async fn check_action(
    headers: &axum::http::HeaderMap,
    action: &str,
    x_tag_hash: Option<Vec<u8>>,
    state: &State,
) -> Result<Event, (StatusCode, String)> {
    // 1) get the header
    let auth = headers
        .get("Authorization")
        .and_then(|v| v.to_str().ok())
        .ok_or((StatusCode::BAD_REQUEST, "missing auth event".to_string()))?;

    // 2) must be "Nostr <base64>"
    let parts: Vec<&str> = auth.split_whitespace().collect();
    if parts.len() != 2 {
        return Err((StatusCode::BAD_REQUEST, "missing auth event".to_string()));
    }
    if parts[0] != "Nostr" {
        return Err((StatusCode::BAD_REQUEST, "invalid auth event".to_string()));
    }

    // 3) base64 decode + JSON parse
    // let raw = base64::decode(parts[1])
    let raw = decode_b64(parts[1])
        .map_log_err((StatusCode::BAD_REQUEST, "invalid base64 for auth event".to_string()))?;
    let event = Event::from_json(&raw)
        .map_log_err((StatusCode::BAD_REQUEST, "invalid auth event".to_string()))?;

    // 4) verify signature & kind
    event.verify().map_log_err((StatusCode::UNAUTHORIZED, "auth event verification failed".to_string()))?;
    if event.kind != nostr_sdk::Kind::Custom(24242) {
        return Err((StatusCode::UNAUTHORIZED, "wrong kind in auth event".to_string()));
    }

    // 5) walk tags
    let now = chrono::Utc::now().timestamp();
    let mut action_ok = false;
    let mut x_tag_ok = x_tag_hash.is_none();

    for tag in event.tags.iter() {
        let fields = tag.clone().to_vec();
        if fields.len() < 2 {
            continue;
        }
        match fields[0].as_str() {
            // expiration: must be in the future
            "expiration" => {
                let exp = fields[1]
                    .parse::<i64>()
                    .map_log_err((StatusCode::BAD_REQUEST, "invalid expiration tag".to_string()))?;
                if exp <= now {
                    return Err((StatusCode::UNAUTHORIZED, "auth event expired".to_string()));
                }
            }
            // t: action
            "t" => {
                if fields[1] == action {
                    action_ok = true;
                }
            }
            // x: hex‐encoded custom tag
            "x" => {
                if let Some(ref x_tag_hash) = x_tag_hash {
                    let x = hex::decode(&fields[1])
                        .map_log_err((StatusCode::BAD_REQUEST, "invalid x tag".to_string()))?;
                    if x.as_slice() == x_tag_hash {
                        x_tag_ok = true;
                    }
                }
            }
            _ => {}
        }
    }

    if !action_ok {
        return Err((StatusCode::UNAUTHORIZED, "invalid action in auth event".to_string()));
    }
    if !x_tag_ok {
        return Err((StatusCode::UNAUTHORIZED, "invalid x tag".to_string()));
    }

    let r = sqlx::query!(
        r#"SELECT 1 as exists FROM filterlist WHERE target = $1 AND target_type = 'pubkey' and grp = 'csam' and blocked LIMIT 1"#,
        &event.pubkey.to_bytes(),
    ).fetch_optional(&state.membership_pool).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "db error".to_string()))?;

    if r.is_some() {
        return Err((StatusCode::UNAUTHORIZED, "pubkey is blocked".to_string()));
    }

    if let Some(ref x_tag_hash) = x_tag_hash {
        if is_blob_blocked(state, x_tag_hash).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "db error".to_string()))? {
            return Err((StatusCode::UNAUTHORIZED, "blob is blocked".to_string()));
        }
    }

    Ok(event)
}

// The part of check_action that needs the hash of the blob, for a request whose blob arrives after
// its authorization was checked (PUT: check_action with no hash before the body is read, this once
// the hash is known): an `x` tag of the verified auth event must name the hash, and the blob must
// not be blocked. Same answers as check_action gives for these.
pub async fn check_x_tag(
    event: &Event,
    x_tag_hash: &Vec<u8>,
    state: &State,
) -> Result<(), (StatusCode, String)> {
    let mut x_tag_ok = false;

    for tag in event.tags.iter() {
        let fields = tag.clone().to_vec();
        if fields.len() < 2 {
            continue;
        }
        if fields[0].as_str() == "x" {
            let x = hex::decode(&fields[1])
                .map_log_err((StatusCode::BAD_REQUEST, "invalid x tag".to_string()))?;
            if x.as_slice() == x_tag_hash {
                x_tag_ok = true;
            }
        }
    }

    if !x_tag_ok {
        return Err((StatusCode::UNAUTHORIZED, "invalid x tag".to_string()));
    }

    if is_blob_blocked(state, x_tag_hash).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "db error".to_string()))? {
        return Err((StatusCode::UNAUTHORIZED, "blob is blocked".to_string()));
    }

    Ok(())
}

// Content types a browser only shows or plays. A blob of any other type (html, svg, scripts, pdf,
// json, text, ...) is whatever its uploader made it, and must not run as a page of this origin.
pub fn is_passive_media_type(content_type: &str) -> bool {
    let content_type = content_type.split(';').next().unwrap_or("").trim().to_ascii_lowercase();
    matches!(content_type.as_str(), "image/jpeg" | "image/png" | "image/gif" | "image/webp" | "image/avif" | "image/vnd.microsoft.icon")
        || content_type.starts_with("video/")
        || content_type.starts_with("audio/")
}

// Headers for an answer about a blob of this content type. Always: the type is not to be guessed.
// `with_content` (the answer carries the blob's bytes) and not passive media: sandboxed, and a
// download instead of a page.
pub fn blob_headers(content_type: &str, with_content: bool) -> Vec<(&'static str, &'static str)> {
    let mut headers = vec![("X-Content-Type-Options", "nosniff")];
    if with_content && !is_passive_media_type(content_type) {
        headers.push(("Content-Security-Policy", "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:"));
        headers.push(("Content-Disposition", "attachment"));
    }
    headers
}

// The answer that carries a blob's bytes itself.
pub fn blob_content_response(content_type: String, data: Vec<u8>) -> Response<axum::body::Body> {
    let mut response = Response::builder()
        .status(StatusCode::OK)
        .header(header::CONTENT_LENGTH, data.len())
        .header("Access-Control-Allow-Methods", "*")
        .header("Access-Control-Allow-Origin", "*")
        .header("Access-Control-Allow-Headers", "*");
    for (name, value) in blob_headers(&content_type, true) {
        response = response.header(name, value);
    }
    response
        .header(header::CONTENT_TYPE, content_type)
        .body(axum::body::Body::from(data))
        .unwrap()
}

pub fn make_response(
    status: StatusCode,
    content_type: &str,
    body: &str,
    extra_headers: Vec<(&str, &str)>
) -> Response<axum::body::Body> {
    let mut hdrs = HashMap::new();
    hdrs.insert("Access-Control-Allow-Origin".to_string(), "*".to_string());
    hdrs.insert("Access-Control-Allow-Methods".to_string(), "*".to_string());
    hdrs.insert(header::CONTENT_TYPE.to_string(), content_type.to_string());
    hdrs.insert(header::CONTENT_LENGTH.to_string(), body.len().to_string());
    for (name, value) in extra_headers.iter() {
        hdrs.insert(name.to_string(), value.to_string());
    }
    let mut builder = Response::builder().status(status);
    for (name, value) in hdrs.iter() {
        builder = builder.header(name, value);
    }
    builder.body(axum::body::Body::from(body.to_string())).unwrap()
}

pub fn get_user_agent(headers: &axum::http::HeaderMap) -> String {
    headers.get("User-Agent").and_then(|v| v.to_str().ok()).unwrap_or("unknown").to_string()
}

pub async fn options_handler(
    headers: axum::http::HeaderMap,
    Extension(config): Extension<Config>,
    Extension(_state): Extension<State>,
    Path(path): Path<String>,
) -> Result<Response<axum::body::Body>, (StatusCode, String)> {
    if config.log_reads { log!("OPTIONS {path} | {}", get_user_agent(&headers)); }
    Ok(make_response(StatusCode::OK, "text/plain", "ok", vec![
        ("Access-Control-Allow-Headers", "Authorization, *"),
        ("Access-Control-Allow-Methods", "GET, PUT, DELETE"),
    ]))
}

pub async fn head_handler(
    headers: axum::http::HeaderMap,
    Extension(config): Extension<Config>,
    Extension(state): Extension<State>,
    Path(path): Path<String>,
) -> Result<Response<axum::body::Body>, (StatusCode, String)> {
    if config.log_reads { log!("HEAD {path} | {}", get_user_agent(&headers)); }
    
    if path == "upload" || path == "media" {
        #[cfg(not(feature = "media-processing"))]
        if path == "media" {
            return Err((StatusCode::NOT_FOUND, "media upload is not supported".to_string()));
        }

        let sha256 = match headers.get("X-SHA-256") {
            Some(value) => match hex::decode(value) {
                Ok(bytes) => bytes,
                Err(_) => return Err((axum::http::StatusCode::UNAUTHORIZED, "Invalid X-SHA-256 header".to_string())),
            },
            None => return Err((axum::http::StatusCode::UNAUTHORIZED, "X-SHA-256 request header is missing".to_string())),
        };

        check_action(&headers, "upload", Some(sha256), &state).await?;

        Ok(make_response(StatusCode::OK, "text/plain", "ok", vec![]))
    } else {
        if let Some(r) = extract_blob_record(&state, &path).await? {
            let size = r.size.to_string();
            let mut headers = vec![
                    (header::CONTENT_LENGTH.as_str(), size.as_str()),
            ];
            headers.extend(blob_headers(&r.content_type, false));
            Ok(make_response(StatusCode::OK, r.content_type.as_str(), "", headers))
        } else {
            Err((StatusCode::NOT_FOUND, "not found".to_string()))
        }
    }
}

pub async fn welcome_page_handler(
    headers: axum::http::HeaderMap,
    Extension(config): Extension<Config>,
    Extension(_state): Extension<State>,
) -> Result<Response<axum::body::Body>, (StatusCode, String)> {
    if config.log_reads { log!("GET / | {}", get_user_agent(&headers)); }
    Ok(make_response(StatusCode::OK, "text/plain", "Welcome to Primal Blossom server. Implemented: BUD-01, BUD-02, BUD-04, BUD-05", vec![]))
}

// How long a client may keep GET's answer about a blob: its redirect to an object-store copy a day,
// to the first-day local copy (which the offload replaces) 5 minutes, a 404 a minute.
pub const REDIRECT_CACHE_CONTROL: &str = "public, max-age=86400";
pub const LOCAL_REDIRECT_CACHE_CONTROL: &str = "public, max-age=300";
pub const NOT_FOUND_CACHE_CONTROL: &str = "public, max-age=60";

pub async fn get_handler(
    headers: axum::http::HeaderMap,
    Extension(config): Extension<Config>,
    Extension(state): Extension<State>,
    Path(path): Path<String>,
) -> Result<Response<axum::body::Body>, (StatusCode, String)> {
    match get_handler_(headers, &config, &state, path).await {
        Err((StatusCode::NOT_FOUND, msg)) => Ok(make_response(StatusCode::NOT_FOUND, "text/plain; charset=utf-8", &msg, vec![
            ("Cache-Control", NOT_FOUND_CACHE_CONTROL),
            ("X-Content-Type-Options", "nosniff"),
        ])),
        r => r,
    }
}

async fn get_handler_(
    headers: axum::http::HeaderMap,
    config: &Config,
    state: &State,
    path: String,
) -> Result<Response<axum::body::Body>, (StatusCode, String)> {
    if config.log_reads { log!("GET {path} | {}", get_user_agent(&headers)); }

    let sha256 = parse_sha256_from_path(&path)?;
    let rec = extract_blob_record(state, &path).await?;

    if let Some(r) = rec {
        // For host-local files (media_url points at our media server) whose bytes are
        // missing from local disk, pull them from the SSH fallback host, verify the
        // sha256, and stream them directly instead of redirecting to a 404.
        if ssh_fallback_enabled(config) && r.media_url.starts_with(&config.media_server_url) {
            let sha256_hex = hex::encode(&sha256);
            if let Ok(rel) = remote_relpath_for(&r.media_url, &config.media_server_url, &sha256_hex) {
                if !exists_in_serving_dir(config, &rel).await {
                    let remote = format!(
                        "{}{rel}",
                        config.ssh_fallback_remote_base.as_deref().unwrap_or("")
                    );
                    log!("GET {path}: local miss, fetching from ssh fallback ({}): {remote}",
                         config.ssh_fallback_host.as_deref().unwrap_or(""));
                    match ssh_fetch_and_verify(config, &rel, &sha256).await {
                        Ok(data) => {
                            log!("GET {path}: served {} bytes from ssh fallback", data.len());
                            return Ok(blob_content_response(r.content_type, data));
                        }
                        Err(e) => {
                            log!("GET {path}: ssh fallback failed: {e}");
                            return Err((StatusCode::NOT_FOUND, "not found".to_string()));
                        }
                    }
                }
            }
        }

        let cache_control = if is_stable_copy(config, &r.media_url) { REDIRECT_CACHE_CONTROL } else { LOCAL_REDIRECT_CACHE_CONTROL };
        let mut response = Response::builder()
            .status(StatusCode::FOUND)
            .header(header::CACHE_CONTROL, cache_control)
            .header(header::LOCATION, r.media_url);
        for (name, value) in blob_headers(&r.content_type, false) {
            response = response.header(name, value);
        }
        Ok(response
            .header(header::CONTENT_TYPE, r.content_type)
            .header("Access-Control-Allow-Methods", "*")
            .header("Access-Control-Allow-Origin", "*")
            .header("Access-Control-Allow-Headers", "*")
            .body(axum::body::Body::empty())
            .unwrap())
    } else {
        Err((StatusCode::NOT_FOUND, "not found".to_string()))
    }
}

pub async fn get_list_handler(
    headers: axum::http::HeaderMap,
    Extension(config): Extension<Config>,
    Extension(state): Extension<State>,
    Path(path): Path<String>,
    Query(params): Query<HashMap<String, String>>,
) -> Result<Response<axum::body::Body>, (StatusCode, String)> {
    if config.log_reads { log!("GET /list/{path} | {}", get_user_agent(&headers)); }
    
    let pk = PublicKey::parse(&path).map_log_err((StatusCode::BAD_REQUEST, "invalid pubkey".to_string()))?;
    let e = check_action(&headers, "list", None, &state).await?;
    
    if e.pubkey != pk {
        return Err((StatusCode::UNAUTHORIZED, "invalid pubkey".to_string()));
    }

    let since = params.get("since").and_then(|v| v.parse::<i64>().ok()).unwrap_or(0);
    let until = params.get("until").and_then(|v| v.parse::<i64>().ok()).unwrap_or(chrono::Utc::now().timestamp());

    let mut res = vec![];
    for r in sqlx::query!(
        r#"
        SELECT mimetype, created_at, path, size, sha256
          FROM media_uploads
         WHERE pubkey = $1
           AND created_at >= $2
           AND created_at <= $3
           AND media_block_id IS null
        "#,
        &pk.to_bytes(),
        since,
        until,
    ).fetch_all(&state.membership_pool).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "db error".to_string()))? {
        let ext = MIMETYPE_EXT.get(&r.mimetype.as_str()).unwrap_or(&"");
        let sha256_hex = hex::encode(&r.sha256.ok_or((StatusCode::INTERNAL_SERVER_ERROR, "invalid sha256".to_string()))?);
        res.push(json!({
                    "url": format!("{}/{}{}", config.base_url, sha256_hex, ext),
                    "sha256": sha256_hex,
                    "size": r.size,
                    "type": r.mimetype,
                    "uploaded": r.created_at,
        }));
    }
    Ok(make_response(StatusCode::OK, "application/json", 
            serde_json::to_string(&res).map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "json error".to_string()))?.as_str(), 
            vec![]))
}

pub async fn delete_handler(
    headers: axum::http::HeaderMap,
    Extension(config): Extension<Config>,
    Extension(state): Extension<State>,
    Path(path): Path<String>,
) -> Result<Response<axum::body::Body>, (StatusCode, String)> {
    log!("DELETE {path} | {}", get_user_agent(&headers));
    
    let sha256 = parse_sha256_from_path(path.as_str())?;

    let b = find_blob(&state, sha256.clone()).await?;

    if let Some(b) = b {
        let e = check_action(&headers, "delete", Some(b.sha256), &state).await?;
        log!("DELETE pubkey: {}", e.pubkey.to_hex());

        if let Some(_) = sqlx::query!(
            r#"
            SELECT 1 as one
              FROM media_uploads
             WHERE sha256 = $1
               AND pubkey = $2
               AND media_block_id IS NULL
             LIMIT 1
            "#,
            sha256,
            &e.pubkey.to_bytes(),
        ).fetch_optional(&state.membership_pool).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "db error".to_string()))? {
            cfg_if::cfg_if! {
                if #[cfg(feature = "media-processing")] {
                    let blossom_url = format!("{}/{}", config.base_url, path);
                    let nid = schedule_processing_node(
                        &state, 
                        "PrimalServer.InternalServices", 
                        "purge_media_",
                        json!({
                            "_ty": "Tuple",
                            "_v": [
                            {"_ty": "PubKeyId", "_v": e.pubkey.to_hex()},
                            blossom_url,
                            ],
                        }), 
                        json!({
                            "extra": {
                                "_ty": "NamedTuple",
                                "_v": {
                                    "initiator_pubkey": {
                                        "_ty": "PubKeyId",
                                        "_v": e.pubkey.to_hex()
                                    }
                                }
                            },
                            "reason": format!("delete from {}", config.base_url),
                        }),
                        ).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "purge_media_ failed".to_string()))?;

                    wait_processing_node(&state, nid).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "wait_processing_node failed".to_string()))?;
                } else {
                    let mut tx = state.membership_pool.begin().await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "db error".to_string()))?;
                    let ulpkcnt  = sqlx::query!(r#"select count(1) as cnt from media_uploads where sha256 = $1 and pubkey = $2"#, sha256, &e.pubkey.to_bytes()).fetch_one(&mut *tx).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "db error".to_string()))?.cnt;
                    let ulallcnt = sqlx::query!(r#"select count(1) as cnt from media_uploads where sha256 = $1"#, sha256).fetch_one(&mut *tx).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "db error".to_string()))?.cnt;
                    sqlx::query!(r#"DELETE FROM media_uploads WHERE sha256 = $1 and pubkey = $2"#, sha256, &e.pubkey.to_bytes()).execute(&state.membership_pool).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "db error".to_string()))?;
                    if let (Some(ulpkcnt), Some(ulallcnt)) = (ulpkcnt, ulallcnt) {
                        if ulpkcnt != 0 && ulpkcnt == ulallcnt {
                            sqlx::query!(r#"DELETE FROM media_storage WHERE sha256 = $1"#, sha256).execute(&state.membership_pool).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "db error".to_string()))?;
                        }
                    }
                    tx.commit().await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "db error".to_string()))?;
                }
            }

            return Ok(make_response(StatusCode::OK, "text/plain", "ok", vec![]))
        }
    }

    Err((StatusCode::NOT_FOUND, "not found".to_string()))
}

pub use sqlx::Transaction;
pub use sqlx::Postgres;
pub use sqlx::Executor;

pub async fn put_handler(
    headers: axum::http::HeaderMap,
    Extension(config): Extension<Config>,
    Extension(state): Extension<State>,
    Path(path): Path<String>,
    RawBody(mut body): RawBody
) -> Result<Response<axum::body::Body>, (StatusCode, String)> {
    // bytes of the request body that were read for the answer (0: answered without reading it)
    let mut size: u64 = 0;

    let r = put_handler_(
        &headers,
        &config,
        &state,
        &path,
        &mut body,
        &mut size
    ).await;

    let request_headers: HashMap<String, String> = headers.iter()
        .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.to_string(), s.to_string())))
        .collect();

    let r = match r {
        Ok((r, e)) => {
            let response_headers: HashMap<String, String> = r.headers().iter()
                .filter_map(|(k, v)| v.to_str().ok().map(|s| (k.to_string(), s.to_string())))
                .collect();

            let _ = insert_log(&state, "blossom.put_handler", &json!({
                "request_headers": request_headers,
                "path": path,
                "size": size,
                "auth_event": json!(e),

                "response_status": r.status().as_u16(),
                "response_headers": response_headers,
                "response": json!(format!("{:?}", r)),
            })).await;
            Ok(r)
        },
        Err((status, msg)) => {
            let _ = insert_log(&state, "blossom.put_handler", &json!({
                "request_headers": request_headers,
                "path": path,
                "size": size,

                "response_status": status.as_u16(),
                "error_msg": msg,
            })).await;
            if status == StatusCode::SERVICE_UNAVAILABLE {
                // no room in the in-flight budget: tell the client when to come back
                Ok(Response::builder()
                    .status(status)
                    .header(header::CONTENT_TYPE, "text/plain; charset=utf-8")
                    .header(header::RETRY_AFTER, INFLIGHT_WAIT_SECS)
                    .body(axum::body::Body::from(msg))
                    .unwrap())
            } else {
                Err((status, msg))
            }
        }
    };

    discard_rest_of_body(&headers, body);
    r
}

// For a request that was answered without (all of) its body: what still arrives of the body is read
// and thrown away for a few seconds after the answer; nothing of it is kept, and the answer does not
// wait for it. Otherwise the connection is closed with unread data on it, and a reverse proxy that
// is still sending the body gets a broken pipe and gives its client a 502 in place of the answer.
fn discard_rest_of_body(headers: &axum::http::HeaderMap, mut body: axum::body::Body) {
    // a client that asked first (Expect: 100-continue) has sent nothing, and reading would tell it to
    if body.is_end_stream() || headers.contains_key(header::EXPECT) {
        return;
    }
    tokio::spawn(async move {
        let _ = tokio::time::timeout(Duration::from_secs(DISCARD_BODY_SECS), async {
            while let Some(Ok(_)) = body.data().await {}
        }).await;
    });
}

fn body_too_large(max: u64) -> (StatusCode, String) {
    (StatusCode::PAYLOAD_TOO_LARGE, format!("larger than the maximum of {max} bytes"))
}

// `size` is set to the number of bytes of the request body that were read.
pub async fn put_handler_(
    headers: &axum::http::HeaderMap,
    config: &Config,
    state: &State,
    path: &String,
    body: &mut axum::body::Body,
    size: &mut u64,
) -> Result<(Response<axum::body::Body>, Event), (StatusCode, String)> {
    if path != "mirror" && path != "upload" && path != "media" {
        log!("PUT {path}: not found, body not read | {}", get_user_agent(&headers));
        return Err((StatusCode::NOT_FOUND, "not found".to_string()));
    }

    #[cfg(not(feature = "media-processing"))]
    if path == "media" {
        return Err((StatusCode::BAD_REQUEST, "media upload is not supported".to_string()));
    }

    // Nothing of the body is read before the authorization is known to be good: everything of it
    // that does not need the blob (signature, kind, action, expiration, blocked pubkey) is checked
    // here; its x tag is compared with the blob's hash once that is known (check_x_tag).
    let e = match check_action(&headers, "upload", None, &state).await {
        Ok(e) => e,
        Err((status, msg)) => {
            log!("PUT {path}: {msg}, body not read | {}", get_user_agent(&headers));
            return Err((status, msg));
        }
    };

    let max_body = if path == "mirror" { MAX_MIRROR_REQUEST_BYTES } else { config.max_upload_bytes() };
    let content_length = headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse::<u64>().ok());
    if let Some(content_length) = content_length {
        if content_length > max_body {
            log!("PUT {path}: body of {content_length} bytes is over the limit of {max_body}, not read | {}", get_user_agent(&headers));
            return Err(body_too_large(max_body));
        }
    }

    let mut inflight = InflightBytes::new(state);

    if path == "mirror" {
        let mut data = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.map_log_err((StatusCode::BAD_REQUEST, "error reading the request body".to_string()))?;
            if (data.len() + chunk.len()) as u64 > max_body {
                log!("PUT {path}: body is over the limit of {max_body} | {}", get_user_agent(&headers));
                return Err(body_too_large(max_body));
            }
            data.extend_from_slice(&chunk);
            *size = data.len() as u64;
        }
        log!("PUT {path}: got {} bytes | {}", data.len(), get_user_agent(&headers));

        let req = serde_json::from_slice::<Value>(&data).map_log_err((StatusCode::BAD_REQUEST, "invalid json".to_string()))?;
        let url = req.get("url").ok_or((StatusCode::BAD_REQUEST, "missing url".to_string()))?.as_str().ok_or((StatusCode::BAD_REQUEST, "invalid url".to_string()))?;
        let parsed_url = reqwest::Url::parse(&url).map_log_err((StatusCode::BAD_REQUEST, "invalid url".to_string()))?;
        let sha256 = parse_sha256_from_path(parsed_url.path())?;
        check_x_tag(&e, &sha256, &state).await?;
        log!("PUT {} pubkey: {}", hex::encode(&sha256), e.pubkey.to_hex());

        let blob = download(url, &config, &mut inflight).await?;
        // what is stored for this authorization is the blob it names (its x tag, the hash in the url)
        if blob.sha256 != sha256 {
            log!("PUT {path}: got a blob with the sha256 {}", hex::encode(&blob.sha256));
            return Err((StatusCode::BAD_REQUEST, "downloaded blob does not match the sha256 in the url".to_string()));
        }
        check_blob_type(&blob).await?;
        let (r, burl) = import_blob(&e, &blob, &config, &state).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "blob import error".to_string()))?;

        #[cfg(feature = "media-processing")]
        {
            let _nid = schedule_media_processing(&config, &state, e.pubkey, &blob, sha256, burl).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "scheduling media processing failed".to_string()))?;
            // wait_processing_node(&config, nid).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "wait_processing_node failed".to_string()))?;
        }

        Ok((make_response(StatusCode::OK, "application/json", 
                serde_json::to_string(&r).map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "json error".to_string()))?.as_str(), 
                vec![]), e))

    } else {
        if let Some(content_length) = content_length {
            if let Err((status, msg)) = inflight.reserve(content_length).await {
                log!("PUT {path}: {msg}, body of {content_length} bytes not read | {}", get_user_agent(&headers));
                return Err((status, msg));
            }
        }

        // the body goes to a temp file, hashed while it arrives
        let mut writer = BlobWriter::new(&config).await?;
        while let Some(chunk) = body.data().await {
            let r = match chunk.map_log_err((StatusCode::BAD_REQUEST, "error reading the request body".to_string())) {
                Ok(chunk) => writer.write(&chunk, max_body, &mut inflight).await,
                Err(err) => Err(err),
            };
            *size = writer.size;
            if let Err((status, msg)) = r {
                log!("PUT {path}: {msg}, after {size} bytes of the body | {}", get_user_agent(&headers));
                return Err((status, msg));
            }
        }
        let blob = writer.finish().await?;
        log!("PUT {path}: got {} bytes | {}", blob.size, get_user_agent(&headers));

        let sha256 = blob.sha256.clone();
        let sha256_hex = hex::encode(&sha256);
        check_x_tag(&e, &sha256, &state).await?;
        log!("PUT {} pubkey: {}", sha256_hex, e.pubkey.to_hex());

        let blob = if path == "media" {
            let file2 = strip_metadata_file(&config, &state, blob.file, false).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "metadata stripping error".to_string()))?;
            let blob2 = BlobFile::of(file2).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "sha256 error".to_string()))?;
            sqlx::query!(r#"INSERT INTO media_metadata_stripping VALUES ($1, $2, now(), $3)"#, 
                &sha256,
                &blob2.sha256,
                json!({"mod": "primal_blossom_server", "func": "put_handler", "pubkey": e.pubkey.to_hex()})
            ).execute(&state.cache_pool).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "db error".to_string()))?;
            blob2
        } else {
            blob
        };

        check_blob_type(&blob).await?;

        let (r, burl) = import_blob(&e, &blob, &config, &state).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "blob import error".to_string()))?;

        #[cfg(feature = "media-processing")]
        {
            let _nid = schedule_media_processing(&config, &state, e.pubkey, &blob, sha256, burl).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "scheduling media processing failed".to_string()))?;
            // wait_processing_node(&config, nid).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "wait_processing_node failed".to_string()))?;
        }

        let res = (make_response(StatusCode::OK, "application/json", 
                serde_json::to_string(&r).map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "json error".to_string()))?.as_str(), 
                vec![]), e);
        Ok(res)
    }
}

// The types that are refused, whichever way the blob came (upload, media, mirror).
async fn check_blob_type(blob: &BlobFile) -> Result<(), (StatusCode, String)> {
    let content_type = parse_mimetype_file(&blob.file.path).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "parsing mimetype failed".to_string()))?;
    if REJECTED_MIMETYPES.contains(content_type.as_str()) {
        return Err((StatusCode::UNSUPPORTED_MEDIA_TYPE, format!("upload rejected: unsupported media type {content_type}")));
    }
    Ok(())
}

// A blob in a temp file under `tempdir` (removed when this is dropped), with the size and the
// sha256 of its content.
pub struct BlobFile {
    file: TempFile,
    pub size: u64,
    pub sha256: Vec<u8>,
}

impl BlobFile {
    // of a file something else wrote (a media tool)
    async fn of(file: TempFile) -> Result<Self, std::io::Error> {
        let (sha256, size) = hash_file(&file.path, None).await?;
        Ok(BlobFile { file, size, sha256 })
    }
}

// Takes a blob chunk by chunk into a temp file, hashing it on the way, so that a blob of any size
// costs this process one chunk of memory.
struct BlobWriter {
    file: TempFile,
    f: tokio::fs::File,
    hasher: sha2::Sha256,
    size: u64,
}

impl BlobWriter {
    async fn new(config: &Config) -> Result<Self, (StatusCode, String)> {
        let file = TempFile::new(config);
        let f = tokio::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(&file.path)
            .await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "temp file error".to_string()))?;
        Ok(BlobWriter { file, f, hasher: sha2::Sha256::new(), size: 0 })
    }

    // 413 when the blob would grow over `max`, 503 when the in-flight budget has no room for the chunk
    async fn write(&mut self, chunk: &[u8], max: u64, inflight: &mut InflightBytes) -> Result<(), (StatusCode, String)> {
        if self.size + chunk.len() as u64 > max {
            return Err(body_too_large(max));
        }
        inflight.received(chunk.len() as u64).await?;
        self.hasher.update(chunk);
        self.f.write_all(chunk).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "temp file error".to_string()))?;
        self.size += chunk.len() as u64;
        Ok(())
    }

    async fn finish(self) -> Result<BlobFile, (StatusCode, String)> {
        let BlobWriter { file, mut f, hasher, size } = self;
        f.flush().await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "temp file error".to_string()))?;
        Ok(BlobFile { file, size, sha256: hasher.finalize().to_vec() })
    }
}

// Read a file in 1 MiB steps: its sha256 and size; with `copy_to`, also written there (created or
// truncated, as write_to_file does).
async fn hash_file(path: &String, copy_to: Option<&String>) -> Result<(Vec<u8>, u64), std::io::Error> {
    let path = path.clone();
    let copy_to = copy_to.cloned();
    tokio::task::spawn_blocking(move || {
        use std::io::Read;
        let mut r = std::fs::File::open(&path)?;
        let mut w = match &copy_to {
            Some(copy_to) => Some(std::fs::OpenOptions::new().create(true).write(true).truncate(true).open(copy_to)?),
            None => None,
        };
        let mut hasher = sha2::Sha256::new();
        let mut buf = vec![0u8; 1024*1024];
        let mut size = 0u64;
        loop {
            let n = match r.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(e),
            };
            hasher.update(&buf[..n]);
            if let Some(w) = w.as_mut() {
                w.write_all(&buf[..n])?;
            }
            size += n as u64;
        }
        if let Some(w) = w.as_mut() {
            w.flush()?;
        }
        Ok((hasher.finalize().to_vec(), size))
    }).await.map_err(|e| std::io::Error::new(std::io::ErrorKind::Other, e))?
}

// Copy a blob's file to `path`; an error (and no file) unless what was written there has the
// blob's size and sha256.
async fn copy_blob(blob: &BlobFile, path: &String) -> Result<(), std::io::Error> {
    let (sha256, size) = hash_file(&blob.file.path, Some(path)).await?;
    if size != blob.size || sha256 != blob.sha256 {
        let _ = tokio::fs::remove_file(path).await;
        return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, "the copy does not have the blob's size and sha256"));
    }
    Ok(())
}

pub async fn import_blob(e: &Event, blob: &BlobFile, config: &Config, state: &State) -> Result<(Value, String), String> {
    let sha256 = blob.sha256.clone();
    let sha256_hex = hex::encode(&sha256);
    log!("import_blob: sha256: {sha256_hex}");

    if is_blob_blocked(state, &sha256).await.map_log_err("db error".to_string())? {
        return Err("blob blocked".to_string());
    }
    
    let size = blob.size as i64;
    let content_type = parse_mimetype_file(&blob.file.path).await.map_log_err("parsing mimetype failed".to_string())?;
    let ext = MIMETYPE_EXT.get(&content_type.as_str()).unwrap_or(&"");

    let t = chrono::Local::now().timestamp() as i64;

    let subdir = format!(
        "/uploads2/{}/{}/{}",
        &sha256_hex[0..1],
        &sha256_hex[1..3],
        &sha256_hex[3..5],
    );

    let key = json!({"type": "member_upload", "pubkey": e.pubkey.to_hex(), "sha256": sha256_hex});
    let h = hex::encode(sha2::Sha256::digest(key.to_string().as_bytes()).to_vec());

    for (host, hostdir) in config.local_storages.iter() {
        let dir = format!("{hostdir}{subdir}");
        tokio::fs::create_dir_all(&dir).await.map_log_err("create_dir_all failed".to_string())?;
        let path = format!("{dir}/{sha256_hex}{ext}");

        if !tokio::fs::metadata(&path).await.is_ok() {
            let path_tmp = format!("{path}.tmp");
            copy_blob(blob, &path_tmp).await.map_log_err("file writing failed".to_string())?;
            tokio::fs::rename(&path_tmp, &path).await.map_log_err("file renaming failed".to_string())?;
            log!("{path_tmp} -> {path}: ok");
        }

        let media_url = format!("{}{subdir}/{sha256_hex}{ext}", config.media_server_url);

        sqlx::query!(
            r#"
            INSERT INTO media_storage (media_url, storage_provider, added_at, key, h, ext, content_type, size, sha256, media_block_id)
            VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10) ON CONFLICT (h, storage_provider) DO UPDATE
            SET media_url = $1, added_at = $3, key = $4, ext = $6, content_type = $7, size = $8, sha256 = $9, media_block_id = $10
            "#,
            media_url,
            host,
            t,
            key.to_string(),
            h,
            ext,
            content_type,
            size,
            &sha256,
            None::<sqlx::types::Uuid>,
        ).execute(&state.cache_pool).await.map_log_err("db error".to_string())?;
    }

    sqlx::query!(
        r#"INSERT INTO media_uploads VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15)"#,
        &e.pubkey.to_bytes(),
        "member_upload",
        key,
        t,
        // media_url,
        format!("{subdir}/{sha256_hex}{ext}"),
        size,
        content_type,
        "",
        1.0,
        0,
        0,
        0.0,
        &sha256,
        None::<String>,
        None::<sqlx::types::Uuid>, // media_block_id
    ).execute(&state.membership_pool).await.map_log_err("db error".to_string())?;

    state.cache.remove(&sha256);

    let blossom_url = format!("{}/{}{}", config.base_url, sha256_hex, ext);

    Ok((
        json!({
            "url": blossom_url,
            "sha256": sha256_hex,
            "size": size,
            "type": content_type,
            "uploaded": t,
        }),
        blossom_url,
    ))
}

#[derive(Debug,Clone)]
pub struct Upload {
    pub sha256:    Vec<u8>,
    pub media_url: String,
    pub mimetype:  String,
    pub size:      i64,
}

pub async fn find_blob(
    state: &State,
    sha256: Vec<u8>,
) -> Result<Option<Upload>, (StatusCode, String)> {
    if let Some(entry) = state.cache.get(&sha256) {
        // log!("cache hit for {sha256}");
        return Ok(entry.clone());
    }
    // log!("cache miss for {sha256}");

    // let t = chrono::Utc::now();
    let r = sqlx::query!(
        r#"
        SELECT BOOL_AND(COALESCE(fl.blocked, FALSE)) AS is_blocked
        FROM media_uploads mu
        LEFT JOIN filterlist fl ON fl.target = mu.pubkey AND fl.target_type = 'pubkey'
        WHERE mu.sha256 = $1
        "#,
        &sha256
    ).fetch_one(&state.membership_pool).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "db error".to_string()))?;

    // let dt = chrono::Utc::now() - t;
    // log!("dt: {:?}", dt.num_microseconds());

    if r.is_blocked.unwrap_or(false) {
        log!("error: uploaded blob {} is blocked", hex::encode(&sha256));
        let result = None;
        state.cache.insert(sha256.clone(), result.clone());
        return Ok(result);
    }

    let r = sqlx::query!(
        r#"
        SELECT ms.sha256,
               ms.media_url,
               ms.content_type AS mimetype,
               ms.size
          FROM media_storage ms
          JOIN media_storage_priority msp
            ON msp.storage_provider = ms.storage_provider
         WHERE ms.sha256 = $1
           AND ms.media_block_id IS NULL
         ORDER BY msp.priority
         LIMIT 1
        "#,
        sha256,
    ).fetch_optional(&state.cache_pool).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "db error".to_string()))?;

    let result = match r {
        Some(r) => match r.sha256 {
            Some(sha256) => Some(Upload {
                sha256,
                media_url: r.media_url,
                mimetype: r.mimetype,
                size: r.size,
            }),
            None => {
                log!("error: sha256 is None");
                None
            },
        },
        None => None,
    };

    state.cache.insert(sha256, result.clone());

    Ok(result)
}

// ---------- POST /resolve: many blobs to their best copy in one request ----------

// The most hashes one /resolve request may name.
pub const RESOLVE_MAX_HASHES: usize = 500;
// The largest /resolve request body: 500 quoted hex hashes are ~34 KB.
pub const RESOLVE_MAX_BODY_BYTES: usize = 64*1024;

// find_blob for many hashes at once, with the same answers: None for a blob that is unknown, blocked
// (every uploader's pubkey is blocked) or has no unblocked copy, else its best-priority copy. Two
// queries for all the hashes not in state.cache; their answers go into it, as find_blob's do.
pub async fn find_blobs(
    state: &State,
    hashes: &[Vec<u8>],
) -> Result<HashMap<Vec<u8>, Option<Upload>>, (StatusCode, String)> {
    let mut found: HashMap<Vec<u8>, Option<Upload>> = HashMap::new();
    let mut misses: Vec<Vec<u8>> = vec![];
    for h in hashes {
        if found.contains_key(h) || misses.contains(h) {
            continue;
        }
        match state.cache.get(h) {
            Some(entry) => { found.insert(h.clone(), entry.clone()); }
            None => misses.push(h.clone()),
        }
    }
    if misses.is_empty() {
        return Ok(found);
    }

    let blocked: HashSet<Vec<u8>> = sqlx::query!(
        r#"
        SELECT mu.sha256 AS "sha256!"
          FROM media_uploads mu
          LEFT JOIN filterlist fl ON fl.target = mu.pubkey AND fl.target_type = 'pubkey'
         WHERE mu.sha256 = ANY($1)
         GROUP BY mu.sha256
        HAVING BOOL_AND(COALESCE(fl.blocked, FALSE))
        "#,
        &misses
    ).fetch_all(&state.membership_pool).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "db error".to_string()))?
        .into_iter().map(|r| r.sha256).collect();

    let mut copies: HashMap<Vec<u8>, Upload> = HashMap::new();
    for r in sqlx::query!(
        r#"
        SELECT DISTINCT ON (ms.sha256)
               ms.sha256 AS "sha256!",
               ms.media_url,
               ms.content_type AS mimetype,
               ms.size
          FROM media_storage ms
          JOIN media_storage_priority msp
            ON msp.storage_provider = ms.storage_provider
         WHERE ms.sha256 = ANY($1)
           AND ms.media_block_id IS NULL
         ORDER BY ms.sha256, msp.priority
        "#,
        &misses
    ).fetch_all(&state.cache_pool).await.map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "db error".to_string()))? {
        copies.insert(r.sha256.clone(), Upload {
            sha256: r.sha256,
            media_url: r.media_url,
            mimetype: r.mimetype,
            size: r.size,
        });
    }

    for h in misses {
        let result = if blocked.contains(&h) {
            log!("error: uploaded blob {} is blocked", hex::encode(&h));
            None
        } else {
            copies.remove(&h)
        };
        state.cache.insert(h.clone(), result.clone());
        found.insert(h, result);
    }
    Ok(found)
}

#[derive(Deserialize)]
pub struct ResolveRequest {
    pub sha256: Vec<String>,
}

// A copy on our own media server (media_server_url) is the first-day local file, which the offload
// replaces by the object-store copy: an address of it is not to be kept long.
pub fn is_stable_copy(config: &Config, media_url: &str) -> bool {
    !media_url.starts_with(&config.media_server_url)
}

// POST /resolve {"sha256": ["<hex>", ...]} (at most RESOLVE_MAX_HASHES) answers, for each hash (lower
// case hex), null when GET would answer 404, else
//   {"url": the address GET redirects to, "blossom_url": the blob's Blossom address,
//    "type", "size", "stable": false while the url is the first-day local copy}.
// For a backend that builds pages with many blobs (Tsunami): one request instead of one redirect
// per blob for each reader. Served on the LAN only; the front door does not pass it on.
pub async fn resolve_handler(
    headers: axum::http::HeaderMap,
    Extension(config): Extension<Config>,
    Extension(state): Extension<State>,
    body: Bytes,
) -> Result<Response<axum::body::Body>, (StatusCode, String)> {
    if config.log_reads { log!("POST resolve {} bytes | {}", body.len(), get_user_agent(&headers)); }
    if body.len() > RESOLVE_MAX_BODY_BYTES {
        return Err((StatusCode::PAYLOAD_TOO_LARGE, format!("request body over {RESOLVE_MAX_BODY_BYTES} bytes")));
    }
    let req: ResolveRequest = serde_json::from_slice(&body)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("expected {{\"sha256\": [hex, ...]}}: {e}")))?;
    if req.sha256.len() > RESOLVE_MAX_HASHES {
        return Err((StatusCode::BAD_REQUEST, format!("more than {RESOLVE_MAX_HASHES} hashes")));
    }
    let mut hashes = Vec::with_capacity(req.sha256.len());
    for s in &req.sha256 {
        match hex::decode(s) {
            Ok(h) if h.len() == 32 => hashes.push(h),
            _ => return Err((StatusCode::BAD_REQUEST, format!("invalid sha256: {s:?}"))),
        }
    }

    let found = find_blobs(&state, &hashes).await?;

    let mut res = serde_json::Map::new();
    for h in &hashes {
        let sha256_hex = hex::encode(h);
        let v = match found.get(h).cloned().flatten() {
            Some(b) => {
                let ext = MIMETYPE_EXT.get(&b.mimetype.as_str()).unwrap_or(&"");
                json!({
                    "url": b.media_url,
                    "blossom_url": format!("{}/{}{}", config.base_url, sha256_hex, ext),
                    "type": b.mimetype,
                    "size": b.size,
                    "stable": is_stable_copy(&config, &b.media_url),
                })
            }
            None => Value::Null,
        };
        res.insert(sha256_hex, v);
    }
    Ok(make_response(StatusCode::OK, "application/json",
            serde_json::to_string(&Value::Object(res)).map_log_err((StatusCode::INTERNAL_SERVER_ERROR, "json error".to_string()))?.as_str(),
            vec![("Cache-Control", "no-store")]))
}

// ---------- SSH fallback for blobs missing from local disk ----------

pub fn ssh_fallback_enabled(config: &Config) -> bool {
    config.ssh_fallback_host.is_some() && config.ssh_fallback_remote_base.is_some()
}

/// Derive and strictly validate the relative storage path from a DB `media_url`.
/// The path is DB-derived (the row is keyed by a hex-validated sha256), but we
/// validate defensively so it can never escape `/uploads*` or carry shell
/// metacharacters. `sha256_hex` is the hex stem parsed from the request path; the
/// fetched file's name must match it, binding the remote path to the requested hash.
pub fn remote_relpath_for(
    media_url: &str,
    media_server_url: &str,
    sha256_hex: &str,
) -> Result<String, (StatusCode, String)> {
    let bad = |m: &str| (StatusCode::NOT_FOUND, m.to_string());

    let rel = media_url
        .strip_prefix(media_server_url)
        .ok_or_else(|| bad("media_url not on media server"))?;

    if !rel.starts_with('/') {
        return Err(bad("relpath must start with /"));
    }
    if !(rel.starts_with("/uploads/") || rel.starts_with("/uploads2/")) {
        return Err(bad("relpath must be under /uploads"));
    }
    // allowlist: alphanumerics plus `/._-` only => no spaces, NUL, or shell metacharacters
    if !rel
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'.' | b'_' | b'-'))
    {
        return Err(bad("relpath has disallowed characters"));
    }
    // reject empty / "." / ".." path components (traversal)
    for comp in rel.split('/').skip(1) {
        if comp.is_empty() || comp == "." || comp == ".." {
            return Err(bad("relpath has invalid component"));
        }
    }
    // bind the filename stem to the requested hash
    let fname = rel.rsplit('/').next().unwrap_or("");
    let stem = fname.split('.').next().unwrap_or("");
    if stem != sha256_hex {
        return Err(bad("relpath filename does not match sha256"));
    }

    Ok(rel.to_string())
}

/// True if the blob exists in the directory media.primal.net serves from on this
/// node (so the 302 redirect would succeed). Cross-node mounts are intentionally
/// not consulted. If `media_serving_dir` is unset, falls back to checking every
/// configured `local_storages` dir (back-compat; may misfire on cross-mounts).
pub async fn exists_in_serving_dir(config: &Config, rel: &str) -> bool {
    match config.media_serving_dir.as_deref() {
        Some(dir) => tokio::fs::metadata(format!("{dir}{rel}")).await.is_ok(),
        None => {
            for hostdir in config.local_storages.values() {
                if tokio::fs::metadata(format!("{hostdir}{rel}")).await.is_ok() {
                    return true;
                }
            }
            false
        }
    }
}

/// Pull a blob from the SSH fallback host (`ssh <host> cat <remote_base><rel>`),
/// returning its bytes only if their sha256 matches `sha256`.
pub async fn ssh_fetch_and_verify(
    config: &Config,
    rel: &str,
    sha256: &[u8],
) -> Result<Vec<u8>, String> {
    let host = config
        .ssh_fallback_host
        .as_deref()
        .ok_or("ssh fallback host not configured")?;
    let base = config
        .ssh_fallback_remote_base
        .as_deref()
        .ok_or("ssh fallback remote_base not configured")?;
    let remote = format!("{base}{rel}");
    let timeout_secs = config.ssh_fallback_timeout_secs.unwrap_or(300);

    let mut cmd = Command::new("ssh");
    cmd.arg("-o").arg("BatchMode=yes")
        .arg("-o").arg("ConnectTimeout=10")
        .arg("-o").arg("StrictHostKeyChecking=accept-new")
        .arg(host)
        .arg("cat")
        .arg(&remote)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);

    let child = cmd.spawn().map_err(|e| format!("ssh spawn failed: {e}"))?;
    let output = tokio::time::timeout(
        std::time::Duration::from_secs(timeout_secs),
        child.wait_with_output(),
    )
    .await
    .map_err(|_| format!("ssh fetch timed out after {timeout_secs}s"))?
    .map_err(|e| format!("ssh wait failed: {e}"))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(format!(
            "ssh cat failed (status {}): {}",
            output.status,
            stderr.trim()
        ));
    }

    let data = output.stdout;
    if get_sha256(&data).await?.as_slice() != sha256 {
        return Err("sha256 mismatch".to_string());
    }
    Ok(data)
}

// ------------------ media ---------------------

pub use tokio::process::Command;
pub use tokio::io::{self, AsyncReadExt, AsyncWriteExt};
pub use std::process::Stdio;

pub use std::collections::HashMap;
pub use std::collections::HashSet;

pub use once_cell::sync::Lazy;
pub use tokio::fs;

pub use std::io::Write;

pub use std::ffi::OsString;

// TODO move to db
static MIMETYPE_EXT: Lazy<HashMap<&str, &str>> = Lazy::new(|| {
    [
        ("image/jpeg", ".jpg"),
        ("image/png", ".png"),
        ("image/gif", ".gif"),
        ("image/webp", ".webp"),
        ("image/svg+xml", ".svg"),
        ("video/mp4", ".mp4"),
        ("video/x-m4v", ".mp4"),
        ("video/mov", ".mov"),
        ("video/webp", ".webp"),
        ("video/webm", ".webm"),
        ("video/quicktime", ".mov"),
        ("video/x-matroska", ".mkv"),
        ("video/3gpp", ".3gp"),
        ("image/vnd.microsoft.icon", ".ico"),
        ("text/plain", ".txt"),
        ("application/json", ".json"),
        ("text/html", ".html"),
        ("text/javascript", ".js"),
        ("application/wasm", ".wasm"),
        ("audio/mpeg", ".mp3"),
        ("audio/wav", ".wav"),
        ("audio/flac", ".flac"),
        ("audio/ogg", ".ogg"),
        ("audio/aac", ".aac"),
        ("application/pdf", ".pdf"),
    ].iter().cloned().collect()
});

// MIME types (as detected by `file --mime-type`) that are rejected on upload.
static REJECTED_MIMETYPES: Lazy<HashSet<&str>> = Lazy::new(|| {
    [
        "application/octet-stream",
    ].iter().cloned().collect()
});

struct TempFile {
    path: String,
}

impl TempFile {
    fn new(config: &Config) -> Self {
        TempFile { 
            path: format!("{}/{}", config.tempdir, uuid::Uuid::new_v4().to_string()),
        }
    }
}

impl Drop for TempFile {
    fn drop(&mut self) {
        if std::path::Path::new(&self.path).exists() {
            let _ = std::fs::remove_file(&self.path);
        }
    }
}

pub async fn parse_mimetype(config: &Config, data: &Vec<u8>) -> tokio::io::Result<String> {
    let tempfile = TempFile::new(config);
    write_to_file(data, &tempfile.path).await?;
    parse_mimetype_file(&tempfile.path).await
}

pub async fn parse_mimetype_file(path: &String) -> tokio::io::Result<String> {
    let output = Command::new("file")
        .arg("-b")
        .arg("--mime-type")
        .arg(path)
        .output()
        .await?;

    let mime_type = String::from_utf8_lossy(&output.stdout).trim().to_string();
    Ok(mime_type)
}

async fn write_to_file(data: &Vec<u8>, path: &String) -> Result<(), std::io::Error> {
    let mut f = tokio::fs::OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .open(path)
        .await?;
    f.write_all(data).await?;
    f.flush().await?;
    Ok(())
}

async fn read_from_file(path: &String) -> Result<Vec<u8>, std::io::Error> {
    let mut f = tokio::fs::OpenOptions::new()
       .read(true)
       .create(false)
       .truncate(false)
       .open(path)
       .await?;
    let mut data = Vec::new();
    f.read_to_end(&mut data).await?;
    Ok(data)
}

fn process_command(config: &Config, program_path: &OsString) -> Command {
    if config.sandboxing {
        let mut cmd = Command::new("bwrap");
        cmd
            .arg("--new-session")
            .arg("--die-with-parent")
            .arg("--unshare-net")
            .arg("--ro-bind").arg("/nix").arg("/nix")
            .arg("--bind").arg(&config.tempdir).arg(&config.tempdir)
            .arg(program_path);
        cmd
    } else {
        Command::new(program_path)
    }
}

pub async fn execute_process(config: &Config, _state: &State, program_path: &OsString, args: &[&str], data: &[u8], verbose: bool) -> io::Result<Vec<u8>> {
    let mut cmd = process_command(config, program_path);

    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if verbose { dbg!(&cmd); }

    let mut child = cmd.spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(data).await?;
    }

    let output = child.wait_with_output().await?;

    if verbose { dbg!(&cmd, program_path, output.status); }

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        if verbose {
            eprintln!("Command stderr: {}", stderr);
        }
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("Command failed with status: {}\n", output.status)
        ));
    }

    Ok(output.stdout)
}

// execute_process for a big input and output: the child's stdin is fed from one file and its stdout
// collected into another while it runs, so neither passes through this process' memory as a whole.
// The child gets the same pipes as with execute_process.
pub async fn execute_process_files(config: &Config, _state: &State, program_path: &OsString, args: &[&str], stdin_path: &String, stdout_path: &String, verbose: bool) -> io::Result<()> {
    let mut cmd = process_command(config, program_path);

    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if verbose { dbg!(&cmd); }

    let mut child = cmd.spawn()?;
    let stdin = child.stdin.take();
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();

    let feed = async {
        if let Some(mut stdin) = stdin {
            let mut input = io::BufReader::with_capacity(1024*1024, fs::File::open(stdin_path).await?);
            io::copy_buf(&mut input, &mut stdin).await?;
        }
        // the child's stdin is closed here
        io::Result::Ok(())
    };
    let collect = async {
        let f = tokio::fs::OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .open(stdout_path)
            .await?;
        let mut output = io::BufWriter::with_capacity(1024*1024, f);
        if let Some(mut stdout) = stdout {
            io::copy(&mut stdout, &mut output).await?;
        }
        output.flush().await?;
        io::Result::Ok(())
    };
    let errors = async {
        let mut data = Vec::new();
        if let Some(mut stderr) = stderr {
            stderr.read_to_end(&mut data).await?;
        }
        io::Result::Ok(data)
    };
    let (fed, collected, errors) = tokio::join!(feed, collect, errors);

    let status = child.wait().await?;

    if verbose { dbg!(&cmd, program_path, status); }

    fed?;
    collected?;

    if !status.success() {
        let errors = errors?;
        let stderr = String::from_utf8_lossy(&errors);
        if verbose {
            eprintln!("Command stderr: {}", stderr);
        }
        return Err(io::Error::new(
            io::ErrorKind::Other,
            format!("Command failed with status: {}\n", status)
        ));
    }

    Ok(())
}

pub async fn strip_metadata(config: &Config, state: &State, data: Vec<u8>, verbose: bool) -> io::Result<Vec<u8>> {
    match execute_process(config, state, &state.exiftool_path, &["-ignoreMinorErrors", "-all=", "-tagsfromfile", "@", "-Orientation", "-"], &data, verbose).await {
        Ok(output) => Ok(output),
        Err(_) => {
            let mime_type = parse_mimetype(config, &data).await?;
            if let Some(ext) = MIMETYPE_EXT.get(&mime_type.as_str()) {
                let ext = ext.replace(&".", &"");
                execute_process(config, state, &state.ffmpeg_path, &["-y", "-i", "-", "-map_metadata", "-1", "-c:v", "copy", "-c:a", "copy", "-f", &ext, "-"], &data, verbose).await
            } else {
                Err(io::Error::new(io::ErrorKind::Other, "unsupported mime type"))
            }
        }
    }
}

pub async fn strip_metadata_2(config: &Config, state: &State, input_data: Vec<u8>, verbose: bool) -> anyhow::Result<Vec<u8>> {
    let input = TempFile::new(config);
    write_to_file(&input_data, &input.path).await?;
    drop(input_data);

    let output = strip_metadata_file(config, state, input, verbose).await?;
    Ok(read_from_file(&output.path).await?)
}

// The stripping itself, on temp files (the tools read and write files or pipes fed from files, so
// the size of the media does not matter to this process). The result is a new temp file, or the
// input itself where nothing is stripped.
async fn strip_metadata_file(config: &Config, state: &State, input: TempFile, verbose: bool) -> anyhow::Result<TempFile> {
    let mime_type = parse_mimetype_file(&input.path).await?;
    if verbose { eprintln!("mime type: {mime_type}"); }

    // For audio files, exiftool typically doesn't support modification, so skip that step
    if mime_type.starts_with("audio/") {
        return Ok(input);
    }

    let file0 = TempFile::new(config);
    execute_process_files(config, state, &state.exiftool_path, &["-ignoreMinorErrors", "-all=", "-tagsfromfile", "@", "-Orientation", "-"], &input.path, &file0.path, verbose).await?;

    if mime_type.starts_with("image/") {
        return Ok(file0);
    }

    // For PDFs and other document types, return the exiftool-processed data without ffmpeg
    if mime_type.starts_with("application/pdf") || mime_type.starts_with("text/") {
        return Ok(file0);
    }

    let file1 = if fs::metadata(&file0.path).await?.len() == 0 && mime_type.starts_with("video/") {
        input
    } else {
        file0
    };

    if let Some(ext) = MIMETYPE_EXT.get(&mime_type.as_str()) {
        let ext = ext.replace(&".", &"");
        if verbose { eprintln!("ext: {ext}"); }

        if verbose { eprintln!("file1: {}", file1.path); }

        let file2 = TempFile::new(config);
        if verbose { eprintln!("file2: {}", file2.path); }

        let args = vec!["-y", "-i", &file1.path, "-map_metadata", "-1", "-c:v", "copy", "-c:a", "copy", "-movflags", "+faststart", "-f", &ext, &file2.path];

        execute_process(config, state, &state.ffmpeg_path, &args, &vec![], verbose).await?;

        if !fs::metadata(&file2.path).await.is_ok() {
            anyhow::bail!("file not found: {}", file2.path);
        }
        Ok(file2)
    } else {
        anyhow::bail!("unsupported mime type")
    }
}

pub use reqwest::Client;
pub use std::time::Duration;

pub async fn download(url: &str, config: &Config, inflight: &mut InflightBytes) -> Result<BlobFile, (StatusCode, String)> {
    download_with_timeout(url, config, 300, inflight).await
}

// The blob at `url`, into a temp file. Not more than Config::max_upload_bytes of it are taken: 413
// when the remote announces more or sends more; 400 for any other failure.
pub async fn download_with_timeout(url: &str, config: &Config, timeout: u64, inflight: &mut InflightBytes) -> Result<BlobFile, (StatusCode, String)> {
    let download_error = (StatusCode::BAD_REQUEST, "download error".to_string());
    let max = config.max_upload_bytes();

    let mut client = Client::builder()
        .timeout(Duration::from_secs(timeout));

    if let Some(proxy) = &config.proxy {
        client = client.proxy(reqwest::Proxy::all(proxy).map_log_err(download_error.clone())?);
    }

    let client = client.build().map_log_err(download_error.clone())?;

    let mut response = client.get(url).send().await.map_log_err(download_error.clone())?;
    if let Some(content_length) = response.content_length() {
        if content_length > max {
            log!("download: {content_length} bytes announced, over the limit of {max}");
            return Err(body_too_large(max));
        }
        inflight.reserve(content_length).await?;
    }

    let mut writer = BlobWriter::new(config).await?;
    while let Some(chunk) = response.chunk().await.map_log_err(download_error.clone())? {
        writer.write(&chunk, max, inflight).await?;
    }
    writer.finish().await
}

pub async fn file_exists_at_url_with_timeout(url: &str, config: &Config, timeout: u64) -> Result<bool, reqwest::Error> {
    let mut client = Client::builder()
        .timeout(Duration::from_secs(timeout));

    if let Some(proxy) = &config.proxy {
        client = client.proxy(reqwest::Proxy::all(proxy)?);
    }

    let client = client.build()?;

    let response = client.head(url).send().await?;
    Ok(response.status().is_success())
}

pub use sqlx::types::time::{OffsetDateTime, PrimitiveDateTime};

pub fn now_primitive() -> PrimitiveDateTime {
    let now = OffsetDateTime::now_utc();
    PrimitiveDateTime::new(now.date(), now.time())
}

pub async fn cache_data(
    config: &Config,
    blob: &BlobFile,
) -> Result<Vec<u8>, String> {
    let sha256 = blob.sha256.clone();
    let sha256_hex = hex::encode(&sha256);
    let dir = format!(
        "{}/{}/{}",
        config.binary_data_cache_dir,
        &sha256_hex[0..2],
        &sha256_hex[2..4],
    );

    if !std::path::Path::new(dir.as_str()).exists() {
        tokio::fs::create_dir_all(&dir).await.map_log_err("create_dir_all failed".to_string())?;
    }

    let path = format!("{}/{}", dir, sha256_hex);
    if !std::path::Path::new(path.as_str()).exists() {
        copy_blob(blob, &path).await.map_log_err("file writing failed".to_string())?;
    }

    Ok(sha256)
}

#[cfg(feature = "media-processing")]
pub async fn schedule_processing_node(
    state: &State,
    module: &str,
    func: &str,
    args: Value,
    kwargs: Value,
) -> Result<Vec<u8>, String> {
    let id_str = json!({"mod": module, "func": func, "args": args, "kwargs": kwargs}).to_string();
    let id_data = id_str.as_bytes().to_vec();
    let id = sha2::Sha256::digest(&id_data).to_vec();

    sqlx::query!(
        r#"
        INSERT INTO processing_nodes (id, created_at, updated_at, mod, func, args, kwargs, exception)
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8)
        ON CONFLICT (id) DO UPDATE SET started_at = null, finished_at = null
        "#,
        id,
        now_primitive(),
        now_primitive(),
        module,
        func,
        args,
        kwargs,
        false,
    )
    .execute(&state.cache_pool)
    .await.map_log_err("db error".to_string())?;

    Ok(id)
}

#[cfg(feature = "media-processing")]
pub async fn schedule_media_processing(
    config: &Config, state: &State,
    pubkey: PublicKey,
    blob: &BlobFile,
    sha256_before: Vec<u8>,
    blossom_url: String,
) -> Result<Vec<u8>, String> {
    schedule_processing_node(
        state, 
        "PrimalServer.App", 
        "import_upload_3",
        json!({
            "_ty": "Tuple",
            "_v": [
                {"_ty": "CacheStorage", "_v": Value::Null},
                {"_ty": "PubKeyId", "_v": pubkey.to_hex()},
                {"_ty": "Vector{UInt8}", "_cache_sha256": hex::encode(&cache_data(config, blob).await?)},
                {"_ty": "Vector{UInt8}", "_v": hex::encode(&sha256_before)},
                blossom_url,
            ],
        }), 
        json!({ }),
    ).await
}

#[cfg(feature = "media-processing")]
pub async fn wait_processing_node(
    state: &State,
    node_id: Vec<u8>,
) -> Result<Value, String> {
    let mut count = 0;
    let delay_ms = 200;
    let timeout_secs = 120;
    let max_count = timeout_secs*1000/delay_ms;
    loop {
        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
        count += 1;
        log!("wait_processing_node {}: {count}/{max_count}", hex::encode(&node_id));
        if count > max_count {
            break;
        }
        let r = sqlx::query!(
            r#"
            SELECT result, exception
              FROM processing_nodes
             WHERE id = $1
               AND finished_at IS NOT NULL
            "#,
            node_id,
        )
        .fetch_optional(&state.cache_pool)
        .await.map_log_err("db error".to_string())?;
        // log!("wait_processing_node {}: {:?}", hex::encode(&node_id), r);
        if let Some(r) = r {
            if r.exception {
                return Err(format!("processing node {} failed: {:?}", hex::encode(&node_id), r.result).to_string());
            } else {
                return Ok(match r.result {
                    None => Value::Null,
                    Some(result) => result,
                });
            }
        }
    }
    Err(format!("processing node {} timed out", hex::encode(node_id)).to_string())
}

async fn get_sha256(data: &Vec<u8>) -> Result<Vec<u8>, String> {
    let data = data.clone(); // TODO use Arc<Vec<u8>> to avoid cloning and blocking async runtime
    tokio::task::spawn_blocking(|| {
        sha2::Sha256::digest(data).to_vec()
    }).await.map_err(|_| "sha256 error".to_string())
}

async fn insert_log(
    state: &State,
    tag: &str,
    data: &Value,
) -> anyhow::Result<()> {
    if let Some(log_pool) = &state.log_pool {
        let r = sqlx::query(
            r#"
            INSERT INTO log (t, hostname, node, tag, data)
            VALUES (now(), $1, $2, $3, $4)
            "#)
            .bind(state.hostname.clone())
            .bind("")
            .bind(tag)
            .bind(data)
        .execute(log_pool).await;

        if let Err(e) = r {
            eprintln!("insert_log failed: {}", e);
        }
    }
    Ok(())
}

async fn is_blob_blocked(state: &State, sha256: &Vec<u8>) -> Result<bool, String> {
    Ok(sqlx::query!(r#"
        select 1 as x
        from media_uploads_media_block_csam mumb
        where mumb.sha256 = $1
        limit 1
        "#,
        &sha256,
    ).fetch_optional(&state.cache_pool).await.map_err(|_| "db error".to_string())?.is_some())
}

#[cfg(test)]
mod tests {
    use super::remote_relpath_for;

    const SRV: &str = "https://media.primal.net";
    const SHA: &str = "ef940339e4e34e12520827cf3651c8bbd93c33ba3e3d2d80defc3909ec429050";

    fn url(p: &str) -> String {
        format!("{SRV}{p}")
    }

    #[test]
    fn accepts_valid_uploads2_path() {
        let rel = remote_relpath_for(&url("/uploads2/e/f9/40/ef940339e4e34e12520827cf3651c8bbd93c33ba3e3d2d80defc3909ec429050.mp3"), SRV, SHA).unwrap();
        assert_eq!(rel, "/uploads2/e/f9/40/ef940339e4e34e12520827cf3651c8bbd93c33ba3e3d2d80defc3909ec429050.mp3");
    }

    #[test]
    fn accepts_legacy_uploads_path() {
        let rel = remote_relpath_for(&url("/uploads/e/f9/40/ef940339e4e34e12520827cf3651c8bbd93c33ba3e3d2d80defc3909ec429050.jpg"), SRV, SHA).unwrap();
        assert!(rel.starts_with("/uploads/"));
    }

    #[test]
    fn rejects_wrong_host_prefix() {
        assert!(remote_relpath_for("https://evil.example.com/uploads2/e/f9/40/x.mp3", SRV, SHA).is_err());
    }

    #[test]
    fn rejects_outside_uploads() {
        assert!(remote_relpath_for(&url("/etc/passwd"), SRV, SHA).is_err());
    }

    #[test]
    fn rejects_path_traversal() {
        assert!(remote_relpath_for(&url("/uploads2/../../etc/passwd"), SRV, SHA).is_err());
        assert!(remote_relpath_for(&url("/uploads2/e/f9/40/../../../../etc/shadow"), SRV, SHA).is_err());
    }

    #[test]
    fn rejects_shell_metacharacters() {
        for p in [
            "/uploads2/e/f9/40/x;rm -rf.mp3",
            "/uploads2/e/f9/40/$(whoami).mp3",
            "/uploads2/e/f9/40/a b.mp3",
            "/uploads2/e/f9/40/a`id`.mp3",
        ] {
            assert!(remote_relpath_for(&url(p), SRV, SHA).is_err(), "should reject {p}");
        }
    }

    #[test]
    fn rejects_filename_not_matching_hash() {
        assert!(remote_relpath_for(&url("/uploads2/e/f9/40/deadbeef.mp3"), SRV, SHA).is_err());
    }

    // Live end-to-end check of the real ssh code path. Requires `ssh blob-archive` access and
    // the file present on that host; run explicitly with `cargo test --lib -- --ignored ssh_live`.
    fn live_config() -> super::Config {
        super::Config {
            port: 0,
            base_url: "https://blossom.primal.net".into(),
            media_server_url: SRV.into(),
            proxy: None,
            binary_data_cache_dir: "/tmp".into(),
            cache_database_url: String::new(),
            membership_database_url: String::new(),
            log_database_url: None,
            local_storages: super::HashMap::new(),
            sandboxing: false,
            tempdir: "/tmp".into(),
            log_reads: false,
            ssh_fallback_host: Some("blob-archive".into()),
            ssh_fallback_remote_base: Some("/srv/blobs".into()),
            ssh_fallback_timeout_secs: Some(60),
            media_serving_dir: Some("/mnt/st1/var/www".into()),
            max_upload_bytes: None,
            max_inflight_upload_bytes: None,
        }
    }

    #[tokio::test]
    #[ignore]
    async fn ssh_live_fetch_and_verify_matches() {
        let cfg = live_config();
        let rel = format!("/uploads2/e/f9/40/{SHA}.mp3");
        // file is absent from the node-local serving dir -> fallback should engage
        assert!(!super::exists_in_serving_dir(&cfg, &rel).await,
                "file unexpectedly present in serving dir; pick a moved-off file");
        let sha256 = hex::decode(SHA).unwrap();
        let data = super::ssh_fetch_and_verify(&cfg, &rel, &sha256).await.unwrap();
        assert_eq!(data.len(), 30378545);
    }

    #[tokio::test]
    #[ignore]
    async fn ssh_live_rejects_on_hash_mismatch() {
        let cfg = live_config();
        let rel = format!("/uploads2/e/f9/40/{SHA}.mp3");
        let wrong = vec![0u8; 32]; // wrong expected hash -> must be rejected
        let err = super::ssh_fetch_and_verify(&cfg, &rel, &wrong).await.unwrap_err();
        assert!(err.contains("sha256 mismatch"), "unexpected error: {err}");
    }
}

// PUT: the authorization is checked before the body is read, the size limits, and what an accepted
// upload leaves behind.
//
// The tests named `db_*` store something and need a database: set BLOSSOM_TEST_DATABASE_URL to a
// THROWAWAY database made from schema.sql (plus the tables of the other databases the queries name:
// filterlist, processing_nodes, media_uploads_media_block_csam) with a media_storage_priority row
// for 'st1'. They insert rows; never point it at a real database. Without the variable they pass
// without testing anything and say so. They also need `file` on the PATH.
#[cfg(test)]
mod put_tests {
    use super::*;
    use nostr_sdk::prelude::{EventBuilder, Keys, Kind, Tag};
    use std::sync::atomic::{AtomicBool, Ordering};

    // a directory of its own for each test: temp files, storage, cache
    struct TestDir(String);

    impl TestDir {
        fn new() -> Self {
            let dir = format!("{}/blossom-test-{}", std::env::temp_dir().display(), uuid::Uuid::new_v4());
            for sub in ["tmp", "storage", "cache"] {
                std::fs::create_dir_all(format!("{dir}/{sub}")).unwrap();
            }
            TestDir(dir)
        }

        // the regular files below a subdirectory
        fn files(&self, sub: &str) -> Vec<String> {
            fn walk(dir: &std::path::Path, found: &mut Vec<String>) {
                for entry in std::fs::read_dir(dir).unwrap() {
                    let p = entry.unwrap().path();
                    if p.is_dir() { walk(&p, found); } else { found.push(p.display().to_string()); }
                }
            }
            let mut found = vec![];
            walk(std::path::Path::new(&format!("{}/{sub}", self.0)), &mut found);
            found
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn config(dir: &TestDir) -> Config {
        Config {
            port: 0,
            base_url: "https://blossom.example.com".into(),
            media_server_url: "https://media.example.com".into(),
            proxy: None,
            binary_data_cache_dir: format!("{}/cache", dir.0),
            cache_database_url: String::new(),
            membership_database_url: String::new(),
            log_database_url: None,
            local_storages: [("st1".to_string(), format!("{}/storage", dir.0))].into_iter().collect(),
            sandboxing: false,
            tempdir: format!("{}/tmp", dir.0),
            log_reads: false,
            ssh_fallback_host: None,
            ssh_fallback_remote_base: None,
            ssh_fallback_timeout_secs: None,
            media_serving_dir: None,
            max_upload_bytes: None,
            max_inflight_upload_bytes: None,
        }
    }

    fn test_database_url() -> Option<String> {
        let url = std::env::var("BLOSSOM_TEST_DATABASE_URL").ok();
        if url.is_none() {
            eprintln!("BLOSSOM_TEST_DATABASE_URL is not set: nothing tested");
        }
        url
    }

    // Without a database url the pools point nowhere and fail when used: a test that gets by with
    // them shows that its request was answered before any database lookup.
    fn state(config: &Config, database_url: Option<&str>) -> State {
        let pool = || PoolOptions::new().connect_lazy(database_url.unwrap_or("postgresql://nobody@127.0.0.1:1/none")).unwrap();
        let tool = |name: &str| which::which(name).map(|p| p.into_os_string()).unwrap_or(OsString::from(name));
        State {
            cache_pool: pool(),
            membership_pool: pool(),
            log_pool: None,
            exiftool_path: tool("exiftool"),
            ffmpeg_path: tool("ffmpeg"),
            cache: Arc::new(DashMap::new()),
            hostname: "test".into(),
            inflight_upload_bytes: Arc::new(InflightBudget::new(config.max_inflight_upload_bytes(), Duration::from_millis(200))),
        }
    }

    fn now() -> i64 {
        chrono::Utc::now().timestamp()
    }

    // "Nostr <base64 of an event of this kind and with these tags>", signed by `keys`
    fn auth_of_kind(keys: &Keys, kind: u16, tags: &[Vec<String>]) -> String {
        let event = EventBuilder::new(Kind::Custom(kind), "test")
            .tags(tags.iter().map(|t| Tag::parse(t.clone()).unwrap()))
            .sign_with_keys(keys)
            .unwrap();
        format!("Nostr {}", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, event.as_json()))
    }

    fn tag(fields: &[&str]) -> Vec<String> {
        fields.iter().map(|f| f.to_string()).collect()
    }

    // a valid upload authorization for the blob with this hash, as a client sends it
    fn upload_auth(keys: &Keys, sha256_hex: &str) -> String {
        auth_of_kind(keys, 24242, &[tag(&["t", "upload"]), tag(&["x", sha256_hex]), tag(&["expiration", &(now() + 600).to_string()])])
    }

    fn headers(auth: Option<&str>, content_length: Option<u64>) -> axum::http::HeaderMap {
        let mut headers = axum::http::HeaderMap::new();
        if let Some(auth) = auth {
            headers.insert("Authorization", auth.parse().unwrap());
        }
        if let Some(content_length) = content_length {
            headers.insert(header::CONTENT_LENGTH, content_length.into());
        }
        headers
    }

    // a request body that records that it was read (and fails)
    fn unreadable_body(read: &Arc<AtomicBool>) -> axum::body::Body {
        let read = read.clone();
        axum::body::Body::wrap_stream(futures::stream::poll_fn(move |_| {
            read.store(true, Ordering::SeqCst);
            std::task::Poll::Ready(Some(Err::<Bytes, std::io::Error>(std::io::Error::new(std::io::ErrorKind::Other, "the body was read"))))
        }))
    }

    // a request body that arrives in these chunks, with no length known beforehand
    fn chunked_body(chunks: Vec<Vec<u8>>) -> axum::body::Body {
        axum::body::Body::wrap_stream(futures::stream::iter(chunks.into_iter().map(|c| Ok::<Bytes, std::io::Error>(Bytes::from(c)))))
    }

    async fn put(config: &Config, state: &State, path: &str, headers: axum::http::HeaderMap, body: axum::body::Body) -> Result<Response<axum::body::Body>, (StatusCode, String)> {
        put_handler(headers, Extension(config.clone()), Extension(state.clone()), Path(path.to_string()), RawBody(body)).await
    }

    async fn body_of(response: Response<axum::body::Body>) -> Vec<u8> {
        let mut body = response.into_body();
        let mut data = vec![];
        while let Some(chunk) = body.data().await {
            data.extend_from_slice(&chunk.unwrap());
        }
        data
    }

    fn sha256_hex(data: &[u8]) -> String {
        hex::encode(sha2::Sha256::digest(data))
    }

    // a 1x1 PNG followed by random bytes: `file` calls it image/png, and no two are the same blob
    fn png() -> Vec<u8> {
        let mut data = hex::decode(concat!(
            "89504e470d0a1a0a0000000d4948445200000001000000010806000000",
            "1f15c4890000000a49444154789c63000100000500010d0a2db4",
            "0000000049454e44ae426082")).unwrap();
        data.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
        data
    }

    #[tokio::test]
    async fn no_authorization_is_answered_without_reading_the_body() {
        let dir = TestDir::new();
        let config = config(&dir);
        let state = state(&config, None);
        for path in ["upload", "media", "mirror"] {
            let read = Arc::new(AtomicBool::new(false));
            let r = put(&config, &state, path, headers(None, None), unreadable_body(&read)).await;
            assert_eq!(r.unwrap_err(), (StatusCode::BAD_REQUEST, "missing auth event".to_string()), "{path}");
            assert!(!read.load(Ordering::SeqCst), "{path}: the body was read");
        }
        assert!(dir.files("tmp").is_empty());
    }

    #[tokio::test]
    async fn bad_authorization_is_answered_without_reading_the_body() {
        let dir = TestDir::new();
        let config = config(&dir);
        let state = state(&config, None);
        let keys = Keys::generate();
        let x = sha256_hex(b"blob");

        // a signed event whose content was changed afterwards: the signature no longer holds
        let signed = upload_auth(&keys, &x);
        let json = decode_b64(signed.trim_start_matches("Nostr ")).unwrap();
        let mut event: Value = serde_json::from_slice(&json).unwrap();
        event["content"] = json!("changed");
        let forged = format!("Nostr {}", base64::Engine::encode(&base64::engine::general_purpose::STANDARD, event.to_string()));

        let expired = auth_of_kind(&keys, 24242, &[tag(&["t", "upload"]), tag(&["x", &x]), tag(&["expiration", &(now() - 10).to_string()])]);
        let other_kind = auth_of_kind(&keys, 1, &[tag(&["t", "upload"]), tag(&["x", &x])]);
        let other_action = auth_of_kind(&keys, 24242, &[tag(&["t", "delete"]), tag(&["x", &x])]);

        for (auth, status, msg) in [
            ("Nostr", StatusCode::BAD_REQUEST, "missing auth event"),
            ("Bearer abcd", StatusCode::BAD_REQUEST, "invalid auth event"),
            ("Nostr ****", StatusCode::BAD_REQUEST, "invalid base64 for auth event"),
            ("Nostr e30=", StatusCode::BAD_REQUEST, "invalid auth event"),
            (forged.as_str(), StatusCode::UNAUTHORIZED, "auth event verification failed"),
            (expired.as_str(), StatusCode::UNAUTHORIZED, "auth event expired"),
            (other_kind.as_str(), StatusCode::UNAUTHORIZED, "wrong kind in auth event"),
            (other_action.as_str(), StatusCode::UNAUTHORIZED, "invalid action in auth event"),
        ] {
            for path in ["upload", "media", "mirror"] {
                let read = Arc::new(AtomicBool::new(false));
                let r = put(&config, &state, path, headers(Some(auth), None), unreadable_body(&read)).await;
                assert_eq!(r.unwrap_err(), (status, msg.to_string()), "{path}: {msg}");
                assert!(!read.load(Ordering::SeqCst), "{path}: {msg}: the body was read");
            }
        }
        assert!(dir.files("tmp").is_empty());
    }

    #[tokio::test]
    async fn unknown_path_is_not_found_without_reading_the_body() {
        let dir = TestDir::new();
        let config = config(&dir);
        let state = state(&config, None);
        let keys = Keys::generate();
        let auth = upload_auth(&keys, &sha256_hex(b"blob"));
        for auth in [None, Some(auth.as_str())] {
            for path in ["uploads", "list", "ef940339e4e34e12520827cf3651c8bbd93c33ba3e3d2d80defc3909ec429050.png"] {
                let read = Arc::new(AtomicBool::new(false));
                let r = put(&config, &state, path, headers(auth, None), unreadable_body(&read)).await;
                assert_eq!(r.unwrap_err(), (StatusCode::NOT_FOUND, "not found".to_string()), "{path}");
                assert!(!read.load(Ordering::SeqCst), "{path}: the body was read");
            }
        }
    }

    // After such an answer the rest of the body is read and dropped (see discard_rest_of_body), but
    // not for a client that waits for "100 Continue" before it sends.
    #[tokio::test]
    async fn rest_of_the_body_is_discarded_only_after_the_answer() {
        let dir = TestDir::new();
        let config = config(&dir);
        let state = state(&config, None);

        let counted_body = |taken: &Arc<std::sync::atomic::AtomicUsize>| {
            let taken = taken.clone();
            axum::body::Body::wrap_stream(futures::stream::iter((0..100).map(move |_| {
                taken.fetch_add(1, Ordering::SeqCst);
                Ok::<Bytes, std::io::Error>(Bytes::from(vec![0u8; 1000]))
            })))
        };

        let taken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let r = put(&config, &state, "upload", headers(None, None), counted_body(&taken)).await;
        assert_eq!(r.unwrap_err(), (StatusCode::BAD_REQUEST, "missing auth event".to_string()));
        assert_eq!(taken.load(Ordering::SeqCst), 0, "the body was read before the answer");
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(taken.load(Ordering::SeqCst), 100);
        assert!(dir.files("tmp").is_empty());

        let taken = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut expecting = headers(None, None);
        expecting.insert(header::EXPECT, "100-continue".parse().unwrap());
        let r = put(&config, &state, "upload", expecting, counted_body(&taken)).await;
        assert_eq!(r.unwrap_err(), (StatusCode::BAD_REQUEST, "missing auth event".to_string()));
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(taken.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn x_tag_must_name_the_blob() {
        let dir = TestDir::new();
        let config = config(&dir);
        let state = state(&config, None);
        let keys = Keys::generate();
        let blob = sha2::Sha256::digest(b"blob").to_vec();
        let event_with = |tags: &[Vec<String>]| {
            EventBuilder::new(Kind::Custom(24242), "test").tags(tags.iter().map(|t| Tag::parse(t.clone()).unwrap())).sign_with_keys(&keys).unwrap()
        };

        let other = event_with(&[tag(&["t", "upload"]), tag(&["x", &sha256_hex(b"another blob")])]);
        assert_eq!(check_x_tag(&other, &blob, &state).await, Err((StatusCode::UNAUTHORIZED, "invalid x tag".to_string())));

        let none = event_with(&[tag(&["t", "upload"])]);
        assert_eq!(check_x_tag(&none, &blob, &state).await, Err((StatusCode::UNAUTHORIZED, "invalid x tag".to_string())));

        let not_hex = event_with(&[tag(&["t", "upload"]), tag(&["x", "zz"])]);
        assert_eq!(check_x_tag(&not_hex, &blob, &state).await, Err((StatusCode::BAD_REQUEST, "invalid x tag".to_string())));
    }

    #[tokio::test]
    async fn blob_writer_hashes_and_keeps_to_the_limit() {
        let dir = TestDir::new();
        let config = config(&dir);
        let budget = Arc::new(InflightBudget::new(10*1024, Duration::from_millis(50)));
        let mut inflight = InflightBytes { budget: budget.clone(), held: 0, received: 0 };

        let mut writer = BlobWriter::new(&config).await.unwrap();
        writer.write(b"hello ", 11, &mut inflight).await.unwrap();
        writer.write(b"world", 11, &mut inflight).await.unwrap();
        let blob = writer.finish().await.unwrap();
        assert_eq!(blob.size, 11);
        assert_eq!(hex::encode(&blob.sha256), sha256_hex(b"hello world"));
        assert_eq!(std::fs::read(&blob.file.path).unwrap(), b"hello world");
        assert_eq!(dir.files("tmp"), vec![blob.file.path.clone()]);
        assert_eq!(hash_file(&blob.file.path, None).await.unwrap(), (blob.sha256.clone(), 11));

        // a copy is checked against the blob's hash; a file that changed underneath is not kept
        let copy = format!("{}/copy", dir.0);
        copy_blob(&blob, &copy).await.unwrap();
        assert_eq!(std::fs::read(&copy).unwrap(), b"hello world");
        std::fs::write(&blob.file.path, b"hello there").unwrap();
        assert!(copy_blob(&blob, &copy).await.is_err());
        assert!(!std::path::Path::new(&copy).exists());

        // dropping the blob removes its temp file
        drop(blob);
        assert!(dir.files("tmp").is_empty());

        // one byte over the limit: 413, and the temp file goes with the writer
        let mut writer = BlobWriter::new(&config).await.unwrap();
        writer.write(b"hello ", 10, &mut inflight).await.unwrap();
        let r = writer.write(b"world", 10, &mut inflight).await;
        assert_eq!(r.unwrap_err().0, StatusCode::PAYLOAD_TOO_LARGE);
        drop(writer);
        assert!(dir.files("tmp").is_empty());

        // what the request held of the budget goes back when its share is dropped
        assert_eq!(budget.permits.available_permits(), 9);
        drop(inflight);
        assert_eq!(budget.permits.available_permits(), 10);
    }

    #[tokio::test]
    async fn inflight_budget_makes_a_request_wait_and_then_refuses_it() {
        let budget = Arc::new(InflightBudget::new(10*1024, Duration::from_millis(50)));
        let mut a = InflightBytes { budget: budget.clone(), held: 0, received: 0 };
        let mut b = InflightBytes { budget: budget.clone(), held: 0, received: 0 };

        // a body with an announced length takes its room at once; its bytes then cost nothing more
        a.reserve(6*1024).await.unwrap();
        assert_eq!(budget.permits.available_permits(), 4);
        a.received(3*1024).await.unwrap();
        a.received(3*1024).await.unwrap();
        assert_eq!(budget.permits.available_permits(), 4);
        // one without takes it as it arrives
        b.received(3*1024 + 1).await.unwrap();
        assert_eq!(budget.permits.available_permits(), 0);
        b.received(1023).await.unwrap();
        // no room left: refused after the wait
        let r = b.received(1).await;
        assert_eq!(r.unwrap_err().0, StatusCode::SERVICE_UNAVAILABLE);
        let mut c = InflightBytes { budget: budget.clone(), held: 0, received: 0 };
        assert_eq!(c.reserve(1).await.unwrap_err().0, StatusCode::SERVICE_UNAVAILABLE);
        // room appears while waiting: the request goes on
        let (r, _) = tokio::join!(c.reserve(6*1024), async {
            tokio::time::sleep(Duration::from_millis(10)).await;
            drop(a);
        });
        r.unwrap();
        assert_eq!(budget.permits.available_permits(), 0);
        drop(b);
        drop(c);
        assert_eq!(budget.permits.available_permits(), 10);

        // one upload of the maximum size always fits into the budget
        let dir = TestDir::new();
        let mut config = config(&dir);
        assert_eq!(config.max_upload_bytes(), 10*1024*1024*1024);
        assert_eq!(config.max_inflight_upload_bytes(), 10*1024*1024*1024);
        config.max_upload_bytes = Some(1024*1024*1024);
        assert_eq!(config.max_inflight_upload_bytes(), 8*1024*1024*1024);
        config.max_inflight_upload_bytes = Some(1);
        assert_eq!(config.max_inflight_upload_bytes(), 1024*1024*1024);
        config.max_upload_bytes = Some(1025);
        let budget = Arc::new(InflightBudget::new(config.max_inflight_upload_bytes(), Duration::from_millis(50)));
        let mut a = InflightBytes { budget: budget.clone(), held: 0, received: 0 };
        a.reserve(1025).await.unwrap();
        assert_eq!(budget.permits.available_permits(), 0);
    }

    #[tokio::test]
    async fn db_upload_is_stored_and_described() {
        let Some(url) = test_database_url() else { return };
        let dir = TestDir::new();
        let config = config(&dir);
        let state = state(&config, Some(&url));
        let keys = Keys::generate();
        let data = png();
        let hash = sha256_hex(&data);
        let sha256 = hex::decode(&hash).unwrap();

        // the body arrives in several chunks, with a Content-Length
        let chunks: Vec<Vec<u8>> = data.chunks(20).map(|c| c.to_vec()).collect();
        let r = put(&config, &state, "upload", headers(Some(&upload_auth(&keys, &hash)), Some(data.len() as u64)), chunked_body(chunks)).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()[header::CONTENT_TYPE], "application/json");
        let descriptor: Value = serde_json::from_slice(&body_of(r).await).unwrap();
        assert_eq!(descriptor["url"], format!("https://blossom.example.com/{hash}.png"));
        assert_eq!(descriptor["sha256"], hash);
        assert_eq!(descriptor["size"], data.len());
        assert_eq!(descriptor["type"], "image/png");
        assert!((now() - descriptor["uploaded"].as_i64().unwrap()).abs() < 60);
        assert_eq!(descriptor.as_object().unwrap().len(), 5);

        // the blob in the storage and in the processing cache, byte for byte; no temp file left
        let rel = format!("uploads2/{}/{}/{}/{hash}.png", &hash[0..1], &hash[1..3], &hash[3..5]);
        assert_eq!(dir.files("storage"), vec![format!("{}/storage/{rel}", dir.0)]);
        assert_eq!(std::fs::read(format!("{}/storage/{rel}", dir.0)).unwrap(), data);
        assert_eq!(std::fs::read(format!("{}/cache/{}/{}/{hash}", dir.0, &hash[0..2], &hash[2..4])).unwrap(), data);
        assert!(dir.files("tmp").is_empty());

        // its rows
        use sqlx::Row;
        let row = sqlx::query("select media_url, storage_provider, ext, content_type, size from media_storage where sha256 = $1")
            .bind(&sha256).fetch_one(&state.cache_pool).await.unwrap();
        assert_eq!(row.get::<String, _>("media_url"), format!("https://media.example.com/{rel}"));
        assert_eq!(row.get::<String, _>("storage_provider"), "st1");
        assert_eq!(row.get::<String, _>("ext"), ".png");
        assert_eq!(row.get::<String, _>("content_type"), "image/png");
        assert_eq!(row.get::<i64, _>("size"), data.len() as i64);
        let row = sqlx::query("select pubkey, path, size, mimetype from media_uploads where sha256 = $1")
            .bind(&sha256).fetch_one(&state.membership_pool).await.unwrap();
        assert_eq!(row.get::<Vec<u8>, _>("pubkey"), keys.public_key().to_bytes().to_vec());
        assert_eq!(row.get::<String, _>("path"), format!("/{rel}"));
        assert_eq!(row.get::<i64, _>("size"), data.len() as i64);
        assert_eq!(row.get::<String, _>("mimetype"), "image/png");
        #[cfg(feature = "media-processing")]
        {
            let row = sqlx::query("select count(*) as n from processing_nodes where func = 'import_upload_3' and args->'_v'->2->>'_cache_sha256' = $1 and args->'_v'->3->>'_v' = $1")
                .bind(&hash).fetch_one(&state.cache_pool).await.unwrap();
            assert_eq!(row.get::<i64, _>("n"), 1);
        }

        // HEAD and GET of the stored blob
        let r = head_handler(headers(None, None), Extension(config.clone()), Extension(state.clone()), Path(format!("{hash}.png"))).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(r.headers()[header::CONTENT_TYPE], "image/png");
        assert_eq!(r.headers()[header::CONTENT_LENGTH], data.len().to_string().as_str());
        let r = get_handler(headers(None, None), Extension(config.clone()), Extension(state.clone()), Path(hash.clone())).await.unwrap();
        assert_eq!(r.status(), StatusCode::FOUND);
        assert_eq!(r.headers()[header::LOCATION], format!("https://media.example.com/{rel}").as_str());
        assert_eq!(r.headers()[header::CONTENT_TYPE], "image/png");
    }

    #[tokio::test]
    async fn db_upload_whose_x_tag_names_another_blob_is_rejected() {
        let Some(url) = test_database_url() else { return };
        let dir = TestDir::new();
        let config = config(&dir);
        let state = state(&config, Some(&url));
        let keys = Keys::generate();
        let data = png();

        let auth = upload_auth(&keys, &sha256_hex(b"another blob"));
        let r = put(&config, &state, "upload", headers(Some(&auth), Some(data.len() as u64)), chunked_body(vec![data.clone()])).await;
        assert_eq!(r.unwrap_err(), (StatusCode::UNAUTHORIZED, "invalid x tag".to_string()));

        // an event without any x tag passes the checks before the body, not the one after it
        let auth = auth_of_kind(&keys, 24242, &[tag(&["t", "upload"])]);
        let r = put(&config, &state, "upload", headers(Some(&auth), Some(data.len() as u64)), chunked_body(vec![data.clone()])).await;
        assert_eq!(r.unwrap_err(), (StatusCode::UNAUTHORIZED, "invalid x tag".to_string()));

        assert!(dir.files("storage").is_empty());
        assert!(dir.files("cache").is_empty());
        assert!(dir.files("tmp").is_empty());
    }

    #[tokio::test]
    async fn db_upload_over_the_limit_is_too_large() {
        let Some(url) = test_database_url() else { return };
        let dir = TestDir::new();
        let mut config = config(&dir);
        config.max_upload_bytes = Some(1000);
        let state = state(&config, Some(&url));
        let keys = Keys::generate();
        let auth = upload_auth(&keys, &sha256_hex(b"blob"));

        for path in ["upload", "media"] {
            // announced: answered without reading the body
            let read = Arc::new(AtomicBool::new(false));
            let r = put(&config, &state, path, headers(Some(&auth), Some(1001)), unreadable_body(&read)).await;
            assert_eq!(r.unwrap_err().0, StatusCode::PAYLOAD_TOO_LARGE, "{path}");
            assert!(!read.load(Ordering::SeqCst), "{path}: the body was read");

            // not announced: cut off while receiving
            let r = put(&config, &state, path, headers(Some(&auth), None), chunked_body(vec![vec![0u8; 600], vec![0u8; 400], vec![0u8; 1]])).await;
            assert_eq!(r.unwrap_err().0, StatusCode::PAYLOAD_TOO_LARGE, "{path}");
        }
        assert!(dir.files("tmp").is_empty());
        assert!(dir.files("storage").is_empty());
        assert_eq!(state.inflight_upload_bytes.permits.available_permits() as u64, config.max_inflight_upload_bytes().div_ceil(INFLIGHT_UNIT));
    }

    #[tokio::test]
    async fn db_upload_of_exactly_the_limit_is_accepted() {
        let Some(url) = test_database_url() else { return };
        let dir = TestDir::new();
        let mut config = config(&dir);
        let data = png();
        config.max_upload_bytes = Some(data.len() as u64);
        let state = state(&config, Some(&url));
        let keys = Keys::generate();
        let hash = sha256_hex(&data);

        let r = put(&config, &state, "upload", headers(Some(&upload_auth(&keys, &hash)), None), chunked_body(vec![data.clone()])).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(dir.files("storage").len(), 1);
        assert!(dir.files("tmp").is_empty());
    }

    #[tokio::test]
    async fn db_mirror_request_over_64k_is_too_large() {
        let Some(url) = test_database_url() else { return };
        let dir = TestDir::new();
        let config = config(&dir);
        let state = state(&config, Some(&url));
        let keys = Keys::generate();
        let auth = upload_auth(&keys, &sha256_hex(b"blob"));

        let read = Arc::new(AtomicBool::new(false));
        let r = put(&config, &state, "mirror", headers(Some(&auth), Some(64*1024 + 1)), unreadable_body(&read)).await;
        assert_eq!(r.unwrap_err().0, StatusCode::PAYLOAD_TOO_LARGE);
        assert!(!read.load(Ordering::SeqCst), "the body was read");

        let r = put(&config, &state, "mirror", headers(Some(&auth), None), chunked_body(vec![vec![b'['; 40*1024], vec![b'['; 24*1024], vec![b'[']])).await;
        assert_eq!(r.unwrap_err().0, StatusCode::PAYLOAD_TOO_LARGE);

        // 64 KiB of it are read and parsed
        let r = put(&config, &state, "mirror", headers(Some(&auth), None), chunked_body(vec![vec![b'['; 64*1024]])).await;
        assert_eq!(r.unwrap_err(), (StatusCode::BAD_REQUEST, "invalid json".to_string()));
    }

    #[tokio::test]
    async fn db_blocked_pubkey_is_answered_without_reading_the_body() {
        let Some(url) = test_database_url() else { return };
        let dir = TestDir::new();
        let config = config(&dir);
        let state = state(&config, Some(&url));
        let keys = Keys::generate();
        sqlx::query("insert into filterlist (target, target_type, blocked, grp) values ($1, 'pubkey', true, 'csam')")
            .bind(keys.public_key().to_bytes().to_vec()).execute(&state.membership_pool).await.unwrap();

        let read = Arc::new(AtomicBool::new(false));
        let r = put(&config, &state, "upload", headers(Some(&upload_auth(&keys, &sha256_hex(b"blob"))), None), unreadable_body(&read)).await;
        assert_eq!(r.unwrap_err(), (StatusCode::UNAUTHORIZED, "pubkey is blocked".to_string()));
        assert!(!read.load(Ordering::SeqCst), "the body was read");
    }

    #[tokio::test]
    async fn db_upload_waits_for_the_inflight_budget_and_is_then_told_to_retry() {
        let Some(url) = test_database_url() else { return };
        let dir = TestDir::new();
        let mut config = config(&dir);
        config.max_upload_bytes = Some(4096);
        config.max_inflight_upload_bytes = Some(4096);
        let state = state(&config, Some(&url));
        let keys = Keys::generate();
        let data = png();
        let hash = sha256_hex(&data);

        // another request holds the budget
        let mut other = InflightBytes::new(&state);
        other.reserve(4000).await.unwrap();

        // with an announced length: told to retry without its body being read
        let read = Arc::new(AtomicBool::new(false));
        let r = put(&config, &state, "upload", headers(Some(&upload_auth(&keys, &hash)), Some(data.len() as u64)), unreadable_body(&read)).await.unwrap();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(r.headers()[header::RETRY_AFTER], "5");
        assert!(!read.load(Ordering::SeqCst), "the body was read");

        // without: when its bytes arrive
        let r = put(&config, &state, "upload", headers(Some(&upload_auth(&keys, &hash)), None), chunked_body(vec![data.clone()])).await.unwrap();
        assert_eq!(r.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(r.headers()[header::RETRY_AFTER], "5");
        assert!(dir.files("tmp").is_empty());
        assert!(dir.files("storage").is_empty());

        // the other request ended: the same uploads go through
        drop(other);
        let r = put(&config, &state, "upload", headers(Some(&upload_auth(&keys, &hash)), Some(data.len() as u64)), chunked_body(vec![data.clone()])).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let r = put(&config, &state, "upload", headers(Some(&upload_auth(&keys, &hash)), None), chunked_body(vec![data.clone()])).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        assert_eq!(state.inflight_upload_bytes.permits.available_permits(), 4);
    }

    const SANDBOX: &str = "sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:";

    #[test]
    fn only_passive_media_is_served_inline() {
        for content_type in ["image/jpeg", "image/png", "image/gif", "image/webp", "image/avif", "image/vnd.microsoft.icon",
                             "video/mp4", "video/quicktime", "video/webm", "audio/mpeg", "audio/ogg", "IMAGE/PNG", "image/png; charset=binary"] {
            assert!(is_passive_media_type(content_type), "{content_type}");
            assert_eq!(blob_headers(content_type, true), vec![("X-Content-Type-Options", "nosniff")], "{content_type}");
            assert_eq!(blob_headers(content_type, false), vec![("X-Content-Type-Options", "nosniff")], "{content_type}");
        }
        for content_type in ["text/html", "image/svg+xml", "text/javascript", "application/wasm", "application/pdf", "application/json",
                             "text/plain", "application/xhtml+xml", "text/xml", "application/octet-stream", "inode/x-empty", "",
                             "image/svg+xml; charset=utf-8", "TEXT/HTML", "imagex/png", "video", "text/html;image/png"] {
            assert!(!is_passive_media_type(content_type), "{content_type}");
            assert_eq!(blob_headers(content_type, true), vec![
                ("X-Content-Type-Options", "nosniff"),
                ("Content-Security-Policy", SANDBOX),
                ("Content-Disposition", "attachment"),
            ], "{content_type}");
            // an answer without the bytes (HEAD, the redirect) has nothing to sandbox
            assert_eq!(blob_headers(content_type, false), vec![("X-Content-Type-Options", "nosniff")], "{content_type}");
        }
    }

    #[tokio::test]
    async fn answer_with_the_bytes_of_a_blob_is_neutralised_by_its_type() {
        for (content_type, active) in [("text/html", true), ("image/svg+xml", true), ("image/png", false)] {
            let r = blob_content_response(content_type.to_string(), b"<script>1</script>".to_vec());
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.headers()[header::CONTENT_TYPE], content_type);
            assert_eq!(r.headers()[header::CONTENT_LENGTH], "18");
            assert_eq!(r.headers()["x-content-type-options"], "nosniff");
            assert_eq!(r.headers()["access-control-allow-origin"], "*");
            if active {
                assert_eq!(r.headers()["content-security-policy"], SANDBOX);
                assert_eq!(r.headers()["content-disposition"], "attachment");
            } else {
                assert!(!r.headers().contains_key("content-security-policy"));
                assert!(!r.headers().contains_key("content-disposition"));
            }
            assert_eq!(body_of(r).await, b"<script>1</script>");
        }
    }

    // html and svg are still accepted (existing clients store them); what changed is how they are answered
    #[tokio::test]
    async fn db_head_and_redirect_of_a_blob_say_nosniff() {
        let Some(url) = test_database_url() else { return };
        let dir = TestDir::new();
        let config = config(&dir);
        let state = state(&config, Some(&url));
        let keys = Keys::generate();
        let unique = uuid::Uuid::new_v4();

        for (data, content_type, ext) in [
            (png(), "image/png", ".png"),
            (format!("<!DOCTYPE html><html><body><script>1</script>{unique}</body></html>").into_bytes(), "text/html", ".html"),
            (format!("<?xml version=\"1.0\"?><svg xmlns=\"http://www.w3.org/2000/svg\"><script>1</script><!--{unique}--></svg>").into_bytes(), "image/svg+xml", ".svg"),
        ] {
            let hash = sha256_hex(&data);
            let r = put(&config, &state, "upload", headers(Some(&upload_auth(&keys, &hash)), Some(data.len() as u64)), chunked_body(vec![data.clone()])).await.unwrap();
            assert_eq!(r.status(), StatusCode::OK, "{content_type}");
            let descriptor: Value = serde_json::from_slice(&body_of(r).await).unwrap();
            assert_eq!(descriptor["type"], content_type);
            assert_eq!(descriptor["url"], format!("https://blossom.example.com/{hash}{ext}"));

            let r = head_handler(headers(None, None), Extension(config.clone()), Extension(state.clone()), Path(format!("{hash}{ext}"))).await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.headers()[header::CONTENT_TYPE], content_type);
            assert_eq!(r.headers()[header::CONTENT_LENGTH], data.len().to_string().as_str());
            assert_eq!(r.headers()["x-content-type-options"], "nosniff", "{content_type}");
            assert!(!r.headers().contains_key("content-disposition"));

            let r = get_handler(headers(None, None), Extension(config.clone()), Extension(state.clone()), Path(format!("{hash}{ext}"))).await.unwrap();
            assert_eq!(r.status(), StatusCode::FOUND);
            assert_eq!(r.headers()[header::CONTENT_TYPE], content_type);
            assert_eq!(r.headers()["x-content-type-options"], "nosniff", "{content_type}");
            assert_eq!(r.headers()["access-control-allow-origin"], "*");
            assert!(r.headers()[header::LOCATION].to_str().unwrap().ends_with(&format!("/{hash}{ext}")));
        }
    }

    async fn resolve(config: &Config, state: &State, body: Vec<u8>) -> Result<Response<axum::body::Body>, (StatusCode, String)> {
        resolve_handler(headers(None, None), Extension(config.clone()), Extension(state.clone()), Bytes::from(body)).await
    }

    // a malformed or oversized /resolve request is refused before any database lookup
    #[tokio::test]
    async fn resolve_refuses_bad_requests_without_the_database() {
        let dir = TestDir::new();
        let config = config(&dir);
        let state = state(&config, None);
        let h = sha256_hex(b"blob");
        for (body, status) in [
            (b"not json".to_vec(), StatusCode::BAD_REQUEST),
            (br#"{"hashes": []}"#.to_vec(), StatusCode::BAD_REQUEST),
            (br#"{"sha256": ["abc"]}"#.to_vec(), StatusCode::BAD_REQUEST),
            (format!(r#"{{"sha256": ["{}"]}}"#, &h[..62]).into_bytes(), StatusCode::BAD_REQUEST),
            (format!(r#"{{"sha256": ["{h}.jpg"]}}"#).into_bytes(), StatusCode::BAD_REQUEST),
            (serde_json::to_vec(&json!({"sha256": vec![h.clone(); RESOLVE_MAX_HASHES + 1]})).unwrap(), StatusCode::BAD_REQUEST),
            (vec![b' '; RESOLVE_MAX_BODY_BYTES + 1], StatusCode::PAYLOAD_TOO_LARGE),
        ] {
            assert_eq!(resolve(&config, &state, body).await.unwrap_err().0, status);
        }
        // nothing asked, nothing looked up
        let r = resolve(&config, &state, br#"{"sha256": []}"#.to_vec()).await.unwrap();
        assert_eq!(body_of(r).await, b"{}");
    }

    // /resolve answers what GET redirects to, null where GET answers 404 (unknown, or every
    // uploader blocked); GET's answers say how long they may be kept
    #[tokio::test]
    async fn db_resolve_answers_as_get_does() {
        let Some(url) = test_database_url() else { return };
        let dir = TestDir::new();
        let config = config(&dir);
        let state = state(&config, Some(&url));
        let keys = Keys::generate();
        let unique = uuid::Uuid::new_v4();

        let mut data = png();
        data.extend_from_slice(unique.as_bytes());
        let hash = sha256_hex(&data);
        let r = put(&config, &state, "upload", headers(Some(&upload_auth(&keys, &hash)), Some(data.len() as u64)), chunked_body(vec![data.clone()])).await.unwrap();
        assert_eq!(r.status(), StatusCode::OK);
        let unknown = sha256_hex(unique.to_string().as_bytes());

        let r = get_handler(headers(None, None), Extension(config.clone()), Extension(state.clone()), Path(format!("{hash}.png"))).await.unwrap();
        assert_eq!(r.status(), StatusCode::FOUND);
        let location = r.headers()[header::LOCATION].to_str().unwrap().to_string();
        // the upload's copy is the local file: kept 5 minutes
        assert!(location.starts_with(&config.media_server_url));
        assert_eq!(r.headers()[header::CACHE_CONTROL], LOCAL_REDIRECT_CACHE_CONTROL);
        let r = get_handler(headers(None, None), Extension(config.clone()), Extension(state.clone()), Path(format!("{unknown}.png"))).await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
        assert_eq!(r.headers()[header::CACHE_CONTROL], NOT_FOUND_CACHE_CONTROL);

        // from the database (empty cache), then from the cache the first answer filled
        for _ in 0..2 {
            let r = resolve(&config, &state, serde_json::to_vec(&json!({"sha256": [hash.to_uppercase(), unknown, hash]})).unwrap()).await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            assert_eq!(r.headers()[header::CONTENT_TYPE], "application/json");
            let v: Value = serde_json::from_slice(&body_of(r).await).unwrap();
            assert_eq!(v, json!({
                hash.clone(): {
                    "url": location,
                    "blossom_url": format!("https://blossom.example.com/{hash}.png"),
                    "type": "image/png",
                    "size": data.len(),
                    "stable": false,
                },
                unknown.clone(): null,
            }));
        }
        state.cache.clear();

        sqlx::query("insert into filterlist (target, target_type, blocked, grp) values ($1, 'pubkey', true, 'csam')")
            .bind(keys.public_key().to_bytes().to_vec()).execute(&state.membership_pool).await.unwrap();
        state.cache.clear();
        let r = resolve(&config, &state, serde_json::to_vec(&json!({"sha256": [hash]})).unwrap()).await.unwrap();
        let v: Value = serde_json::from_slice(&body_of(r).await).unwrap();
        assert_eq!(v, json!({hash.clone(): null}));
        let r = get_handler(headers(None, None), Extension(config.clone()), Extension(state.clone()), Path(format!("{hash}.png"))).await.unwrap();
        assert_eq!(r.status(), StatusCode::NOT_FOUND);
    }

    // a copy outside our own media server is the lasting one
    #[test]
    fn only_a_copy_off_the_media_server_is_stable() {
        let dir = TestDir::new();
        let config = config(&dir);
        assert!(!is_stable_copy(&config, "https://media.example.com/uploads2/a/b/c.png"));
        assert!(is_stable_copy(&config, "https://r2a.example.com/uploads2/a/b/c.png"));
    }

    // /mirror stores only the blob that the url (and with it the authorization's x tag) names
    #[tokio::test]
    async fn db_mirror_of_other_bytes_than_named_is_rejected() {
        let Some(url) = test_database_url() else { return };
        let dir = TestDir::new();
        let config = config(&dir);
        let state = state(&config, Some(&url));
        let keys = Keys::generate();
        let (named, served) = (png(), png());
        let hash = sha256_hex(&named);

        for announce in [true, false] {
            let remote = blob_server(vec![(format!("{hash}.png"), served.clone())], announce).await;
            let request = json!({"url": format!("{remote}/{hash}.png")}).to_string().into_bytes();
            let r = put(&config, &state, "mirror", headers(Some(&upload_auth(&keys, &hash)), None), chunked_body(vec![request])).await;
            assert_eq!(r.unwrap_err(), (StatusCode::BAD_REQUEST, "downloaded blob does not match the sha256 in the url".to_string()));
        }
        // a url whose name is no sha256 at all (hex of another length): nothing can match it
        let remote = blob_server(vec![("abcd.png".to_string(), served.clone())], true).await;
        let request = json!({"url": format!("{remote}/abcd.png")}).to_string().into_bytes();
        let r = put(&config, &state, "mirror", headers(Some(&upload_auth(&keys, "abcd")), None), chunked_body(vec![request])).await;
        assert_eq!(r.unwrap_err(), (StatusCode::BAD_REQUEST, "downloaded blob does not match the sha256 in the url".to_string()));

        assert!(dir.files("storage").is_empty());
        assert!(dir.files("cache").is_empty());
        assert!(dir.files("tmp").is_empty());
        use sqlx::Row;
        for h in [sha256_hex(&named), sha256_hex(&served)] {
            let row = sqlx::query("select count(*) as n from media_uploads where sha256 = $1").bind(hex::decode(&h).unwrap()).fetch_one(&state.membership_pool).await.unwrap();
            assert_eq!(row.get::<i64, _>("n"), 0);
        }
    }

    // /mirror refuses the types /upload refuses
    #[tokio::test]
    async fn db_mirror_of_a_rejected_type_is_unsupported() {
        let Some(url) = test_database_url() else { return };
        let dir = TestDir::new();
        let config = config(&dir);
        let state = state(&config, Some(&url));
        let keys = Keys::generate();
        let mut data = vec![0u8, 1, 2, 3];
        data.extend_from_slice(uuid::Uuid::new_v4().as_bytes());
        let hash = sha256_hex(&data);
        let rejected = (StatusCode::UNSUPPORTED_MEDIA_TYPE, "upload rejected: unsupported media type application/octet-stream".to_string());

        let r = put(&config, &state, "upload", headers(Some(&upload_auth(&keys, &hash)), None), chunked_body(vec![data.clone()])).await;
        assert_eq!(r.unwrap_err(), rejected);

        let remote = blob_server(vec![(hash.clone(), data.clone())], true).await;
        let request = json!({"url": format!("{remote}/{hash}")}).to_string().into_bytes();
        let r = put(&config, &state, "mirror", headers(Some(&upload_auth(&keys, &hash)), None), chunked_body(vec![request])).await;
        assert_eq!(r.unwrap_err(), rejected);

        assert!(dir.files("storage").is_empty());
        assert!(dir.files("cache").is_empty());
        assert!(dir.files("tmp").is_empty());
    }

    // serves these blobs at /<name> on a loopback port; `announce`: with a Content-Length
    async fn blob_server(blobs: Vec<(String, Vec<u8>)>, announce: bool) -> String {
        let blobs: Arc<HashMap<String, Vec<u8>>> = Arc::new(blobs.into_iter().collect());
        let app = Router::new().route("/:name", get(move |Path(name): Path<String>| {
            let blobs = blobs.clone();
            async move {
                match blobs.get(&name) {
                    Some(data) if announce => Response::builder().status(StatusCode::OK).body(axum::body::Body::from(data.clone())).unwrap(),
                    Some(data) => {
                        let chunks: Vec<Vec<u8>> = data.chunks(16*1024).map(|c| c.to_vec()).collect();
                        Response::builder().status(StatusCode::OK).body(chunked_body(chunks)).unwrap()
                    }
                    None => Response::builder().status(StatusCode::NOT_FOUND).body(axum::body::Body::empty()).unwrap(),
                }
            }
        }));
        let server = axum::Server::bind(&"127.0.0.2:0".parse().unwrap()).serve(app.into_make_service());
        let addr = server.local_addr();
        tokio::spawn(server);
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn db_mirror_stores_the_remote_blob() {
        let Some(url) = test_database_url() else { return };
        let dir = TestDir::new();
        let config = config(&dir);
        let state = state(&config, Some(&url));
        let keys = Keys::generate();
        let data = png();
        let hash = sha256_hex(&data);

        for announce in [true, false] {
            let remote = blob_server(vec![(format!("{hash}.png"), data.clone())], announce).await;
            let request = json!({"url": format!("{remote}/{hash}.png")}).to_string().into_bytes();
            let r = put(&config, &state, "mirror", headers(Some(&upload_auth(&keys, &hash)), Some(request.len() as u64)), chunked_body(vec![request])).await.unwrap();
            assert_eq!(r.status(), StatusCode::OK);
            let descriptor: Value = serde_json::from_slice(&body_of(r).await).unwrap();
            assert_eq!(descriptor["url"], format!("https://blossom.example.com/{hash}.png"));
            assert_eq!(descriptor["sha256"], hash);
            assert_eq!(descriptor["size"], data.len());
            assert_eq!(descriptor["type"], "image/png");
            let rel = format!("uploads2/{}/{}/{}/{hash}.png", &hash[0..1], &hash[1..3], &hash[3..5]);
            assert_eq!(std::fs::read(format!("{}/storage/{rel}", dir.0)).unwrap(), data);
            assert!(dir.files("tmp").is_empty());
        }

        // the x tag is compared with the hash in the url
        let remote = blob_server(vec![(format!("{hash}.png"), data.clone())], true).await;
        let request = json!({"url": format!("{remote}/{hash}.png")}).to_string().into_bytes();
        let r = put(&config, &state, "mirror", headers(Some(&upload_auth(&keys, &sha256_hex(b"another blob"))), None), chunked_body(vec![request])).await;
        assert_eq!(r.unwrap_err(), (StatusCode::UNAUTHORIZED, "invalid x tag".to_string()));
    }

    #[tokio::test]
    async fn db_mirror_of_a_blob_over_the_limit_is_too_large() {
        let Some(url) = test_database_url() else { return };
        let dir = TestDir::new();
        let mut config = config(&dir);
        config.max_upload_bytes = Some(100*1024);
        let state = state(&config, Some(&url));
        let keys = Keys::generate();
        let mut data = png();
        data.resize(100*1024 + 1, 7);
        let hash = sha256_hex(&data);

        // announced by the remote, or only noticed while its body arrives
        for announce in [true, false] {
            let remote = blob_server(vec![(format!("{hash}.png"), data.clone())], announce).await;
            let request = json!({"url": format!("{remote}/{hash}.png")}).to_string().into_bytes();
            let r = put(&config, &state, "mirror", headers(Some(&upload_auth(&keys, &hash)), None), chunked_body(vec![request])).await;
            assert_eq!(r.unwrap_err().0, StatusCode::PAYLOAD_TOO_LARGE, "announce: {announce}");
            assert!(dir.files("tmp").is_empty());
            assert!(dir.files("storage").is_empty());
        }
        assert_eq!(state.inflight_upload_bytes.permits.available_permits() as u64, config.max_inflight_upload_bytes().div_ceil(INFLIGHT_UNIT));

        // nothing answers at the url
        let request = json!({"url": format!("http://127.0.0.2:1/{hash}.png")}).to_string().into_bytes();
        let r = put(&config, &state, "mirror", headers(Some(&upload_auth(&keys, &hash)), None), chunked_body(vec![request])).await;
        assert_eq!(r.unwrap_err(), (StatusCode::BAD_REQUEST, "download error".to_string()));
    }
}

