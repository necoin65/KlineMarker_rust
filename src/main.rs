use axum::{
    extract::{ConnectInfo, Query, State},
    http::StatusCode,
    response::{IntoResponse, Redirect},
    routing::get,
    Json, Router,
};
use chrono::TimeZone;
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet, VecDeque},
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::sync::Mutex;
use tower_http::trace::TraceLayer;

#[derive(Debug, Deserialize, Clone)]
struct Config {
    listen_port: u16,
    binance_api: String,
    max_requests_per_minute: u32,
    enable_whitelist: bool,
    whitelist_ips: Vec<String>,
    default_interval: String,
    default_limit: u32,
    cleanup_interval_seconds: u64,
}

#[derive(Serialize)]
struct KlineItem {
    date_str: String,
    open: String,
    close: String,
    high: String,
    low: String,
    amo: String,
    data_time: String,
    open_time: String,
    close_time: String,
    amo_price: String,
    amo_num: String,
    amo_buy: String,
    amo_buy_price: String,
    unknown: String,
    marker: String,
}

#[derive(Clone)]
struct AppState {
    config: Config,
    client: Client,
    whitelist: HashSet<IpAddr>,
    limiter: Arc<Mutex<RateLimiter>>,
}

struct RateLimiter {
    requests: HashMap<IpAddr, VecDeque<Instant>>,
}

impl RateLimiter {
    fn new() -> Self {
        Self { requests: HashMap::new() }
    }

    fn allow(&mut self, ip: IpAddr, max: u32) -> bool {
        let now = Instant::now();
        let window = Duration::from_secs(60);
        let entry = self.requests.entry(ip).or_default();
        while let Some(&front) = entry.front() {
            if now.duration_since(front) > window {
                entry.pop_front();
            } else {
                break;
            }
        }
        if entry.len() >= max as usize {
            false
        } else {
            entry.push_back(now);
            true
        }
    }

    fn cleanup(&mut self) {
        let now = Instant::now();
        let window = Duration::from_secs(60);
        self.requests.retain(|_, list| {
            list.retain(|t| now.duration_since(*t) <= window);
            !list.is_empty()
        });
    }
}

#[derive(Deserialize)]
struct KlineParams {
    symbol: Option<String>,
    interval: Option<String>,
    limit: Option<u32>,
    #[serde(rename = "startTime")]
    start_time: Option<String>,
    #[serde(rename = "endTime")]
    end_time: Option<String>,
}

fn to_clean_string(v: &serde_json::Value) -> String {
    match v {
        serde_json::Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else if let Some(f) = n.as_f64() {
                format!("{:.0}", f)
            } else {
                n.to_string()
            }
        }
        serde_json::Value::String(s) => s.clone(),
        _ => v.to_string(),
    }
}

fn convert_to_marker(open: &str, close: &str) -> String {
    let o: f64 = open.parse().unwrap_or(0.0);
    let c: f64 = close.parse().unwrap_or(0.0);
    let diff = c - o;
    if diff.abs() < 1e-8 {
        "F".to_string()
    } else if diff > 0.0 {
        "U".to_string()
    } else {
        "D".to_string()
    }
}

fn get_real_ip(addr: SocketAddr, headers: &axum::http::HeaderMap) -> IpAddr {
    let ip = addr.ip();
    if !ip.is_loopback() {
        return ip;
    }
    if let Some(xff) = headers.get("x-forwarded-for") {
        if let Ok(s) = xff.to_str() {
            if let Some(first) = s.split(',').next() {
                if let Ok(real) = first.trim().parse::<IpAddr>() {
                    return real;
                }
            }
        }
    }
    if let Some(real) = headers.get("x-real-ip") {
        if let Ok(s) = real.to_str() {
            if let Ok(ip) = s.trim().parse::<IpAddr>() {
                return ip;
            }
        }
    }
    ip
}

async fn kline_handler(
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    headers: axum::http::HeaderMap,
    Query(params): Query<KlineParams>,
    State(state): State<AppState>,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let ip = get_real_ip(addr, &headers);

    if state.config.enable_whitelist && !state.whitelist.contains(&ip) {
        tracing::warn!("IP {} not in whitelist", ip);
        return Err(StatusCode::FORBIDDEN);
    }

    {
        let mut limiter = state.limiter.lock().await;
        if !limiter.allow(ip, state.config.max_requests_per_minute) {
            tracing::warn!("Rate limit exceeded for IP {}", ip);
            return Err(StatusCode::TOO_MANY_REQUESTS);
        }
    }

    let symbol = params.symbol.as_deref().unwrap_or("").to_uppercase();
    if symbol.is_empty() {
        return Err(StatusCode::BAD_REQUEST);
    }

    let interval = params.interval.unwrap_or_else(|| state.config.default_interval.clone());
    let mut limit = params.limit.unwrap_or(state.config.default_limit);
    if limit > 1000 {
        limit = 1000;
    }

    let base = state.config.binance_api.trim_end_matches('/');
    let mut url = format!(
        "{}/api/v3/uiKlines?symbol={}&interval={}&limit={}",
        base, symbol, interval, limit
    );
    if let Some(st) = &params.start_time {
        url.push_str("&startTime=");
        url.push_str(st);
    }
    if let Some(et) = &params.end_time {
        url.push_str("&endTime=");
        url.push_str(et);
    }

    tracing::info!("Fetching: {}", url);

    let resp = match state.client.get(&url).send().await {
        Ok(r) => r,
        Err(e) => {
            tracing::error!("binance request failed: {}", e);
            return Err(StatusCode::BAD_GATEWAY);
        }
    };

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        let snippet = if body.len() > 200 { &body[..200] } else { &body };
        tracing::error!("binance non-200 status={} body={}", status, snippet);
        return Err(StatusCode::BAD_GATEWAY);
    }

    let bytes = match resp.bytes().await {
        Ok(b) => b,
        Err(e) => {
            tracing::error!("read body failed: {}", e);
            return Err(StatusCode::BAD_GATEWAY);
        }
    };
    if bytes.len() > 4 << 20 {
        tracing::error!("binance response exceeded 4MiB limit");
        return Err(StatusCode::BAD_GATEWAY);
    }

    let raw: Vec<Vec<serde_json::Value>> = match serde_json::from_slice(&bytes) {
        Ok(v) => v,
        Err(e) => {
            tracing::error!("invalid json from binance: {}", e);
            return Err(StatusCode::BAD_GATEWAY);
        }
    };

    let mut list = Vec::new();
    let mut markers = String::new();

    for item in &raw {
        if item.len() < 12 {
            continue;
        }
        let open_time = to_clean_string(&item[0]);
        let open = to_clean_string(&item[1]);
        let high = to_clean_string(&item[2]);
        let low = to_clean_string(&item[3]);
        let close = to_clean_string(&item[4]);
        let amo = to_clean_string(&item[5]);
        let close_time = to_clean_string(&item[6]);
        let amo_price = to_clean_string(&item[7]);
        let amo_num = to_clean_string(&item[8]);
        let amo_buy = to_clean_string(&item[9]);
        let amo_buy_price = to_clean_string(&item[10]);
        let unknown = to_clean_string(&item[11]);

        let mut date_str = open_time.clone();
        let mut data_time = String::new();
        if let Ok(ts) = open_time.parse::<i64>() {
            if let Some(dt) = chrono::Utc.timestamp_millis_opt(ts).single() {
                data_time = dt.format("%Y-%m-%d %H:%M:%S").to_string();
                date_str = dt.format("%Y%m%d%H%M%S").to_string();
            }
        }

        let marker = convert_to_marker(&open, &close);
        markers.push_str(&marker);

        list.push(KlineItem {
            date_str,
            open,
            close,
            high,
            low,
            amo,
            data_time,
            open_time,
            close_time,
            amo_price,
            amo_num,
            amo_buy,
            amo_buy_price,
            unknown,
            marker,
        });
    }

    let result = serde_json::json!({
        "symbol": symbol,
        "interval": interval,
        "limit": limit,
        "count": list.len(),
        "markers": markers,
        "legend": "U=Up (Bullish), D=Down (Bearish), F=Flat",
        "data": list,
    });

    Ok(Json(result))
}

async fn health() -> impl IntoResponse {
    Json(serde_json::json!({"status": "ok"}))
}

async fn root() -> Redirect {
    Redirect::to("/kline")
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();

    let config_content = std::fs::read_to_string("config.json")
        .expect("Failed to read config.json");
    let mut config: Config = serde_json::from_str(&config_content)
        .expect("Failed to parse config.json");

    if config.default_interval.is_empty() {
        config.default_interval = "1m".to_string();
    }
    if config.default_limit == 0 {
        config.default_limit = 50;
    }
    if config.cleanup_interval_seconds == 0 {
        config.cleanup_interval_seconds = 60;
    }

    let mut whitelist = HashSet::new();
    for ip_str in &config.whitelist_ips {
        if let Ok(ip) = ip_str.parse::<IpAddr>() {
            whitelist.insert(ip);
        } else {
            tracing::warn!("Invalid IP in whitelist: {}", ip_str);
        }
    }

    let client = Client::builder()
        .timeout(Duration::from_secs(10))
        .build()?;

    let limiter = Arc::new(Mutex::new(RateLimiter::new()));
    let state = AppState {
        config: config.clone(),
        client,
        whitelist,
        limiter: limiter.clone(),
    };

    let cleanup_interval = Duration::from_secs(config.cleanup_interval_seconds);
    let limiter_for_cleanup = limiter.clone();
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(cleanup_interval);
        loop {
            interval.tick().await;
            let mut lim = limiter_for_cleanup.lock().await;
            lim.cleanup();
        }
    });

    let app = Router::new()
        .route("/", get(root))
        .route("/kline", get(kline_handler))
        .route("/health", get(health))
        .layer(TraceLayer::new_for_http())
        .with_state(state);

    let addr = SocketAddr::from(([0, 0, 0, 0], config.listen_port));
    let example = format!(
        "http://127.0.0.1:{}/kline?symbol=BTCUSDT&interval=15m&limit=100",
        config.listen_port
    );

    tracing::info!("Listening on http://{}", addr);
    tracing::info!("Default interval={}, limit={}", config.default_interval, config.default_limit);
    tracing::info!("Whitelist enabled: {}, max/min: {}", config.enable_whitelist, config.max_requests_per_minute);
    tracing::info!("Cleanup interval: {}s", config.cleanup_interval_seconds);
    tracing::info!("Usage examples: {}", example);

    let listener = tokio::net::TcpListener::bind(addr).await?;
    axum::serve(
        listener,
        app.into_make_service_with_connect_info::<SocketAddr>(),
    )
        .await?;

    Ok(())
}