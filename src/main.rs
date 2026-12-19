// Alocador mais rápido que o padrão (importante no binário estático com musl).
#[cfg(target_pointer_width = "64")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use revolution_dns::acl::Acl;
use revolution_dns::blocklist::Blocklist;
use revolution_dns::cache::{Cache, CacheConfig};
use revolution_dns::config::Config;
use revolution_dns::metrics::{self, Metrics};
use revolution_dns::server::{self, Limits, Resolver};
use revolution_dns::upstream::{RecursorOptions, RecursorUpstream, ROOT_HINTS};
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,hickory_recursor=warn,hickory_proto=warn".into()),
        )
        .init();
    if let Err(e) = run().await {
        tracing::error!("{e}");
        std::process::exit(1);
    }
}

async fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    // `revolution-dns stats [endereço]` imprime as estatísticas no formato do
    // `unbound-control stats_noreset`.
    if args.get(1).map(String::as_str) == Some("stats") {
        let addr = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:9153");
        return print_stats(addr).await;
    }
    let path = args.get(1).cloned().unwrap_or_else(|| "config.toml".into());
    let cfg = Config::from_file(&path)?;

    let acl = Acl::parse(&cfg.acl.allow)?;
    let blocklist = match &cfg.blocklist.file {
        Some(f) => Blocklist::from_file(f).map_err(|e| format!("não consegui ler a lista de bloqueio {f}: {e}"))?,
        None => Blocklist::default(),
    };

    let roots: Vec<IpAddr> = if cfg.recursor.roots.is_empty() {
        ROOT_HINTS.iter().map(|s| s.parse().unwrap()).collect()
    } else {
        cfg.recursor.roots.iter().map(|s| s.parse().map_err(|_| format!("IP de raiz inválido: {s}"))).collect::<Result<_, _>>()?
    };
    let deny_servers = cfg
        .recursor
        .deny_servers
        .iter()
        .map(|s| s.parse().map_err(|_| format!("rede inválida em deny_servers: {s}")))
        .collect::<Result<_, _>>()?;
    let upstream = RecursorUpstream::new(RecursorOptions {
        roots,
        dnssec_validate: cfg.recursor.dnssec,
        case_randomization: cfg.recursor.case_randomization,
        deny_servers,
        record_cache_size: cfg.recursor.record_cache_size,
    })?;
    let validating = upstream.is_validating();

    let cache = Cache::new(CacheConfig {
        max_entries: cfg.cache.max_entries,
        min_ttl: Duration::from_secs(cfg.cache.min_ttl),
        max_ttl: Duration::from_secs(cfg.cache.max_ttl),
        negative_max_ttl: Duration::from_secs(cfg.cache.negative_max_ttl),
    });
    let limits = Limits {
        resolve_timeout: Duration::from_secs(cfg.limits.resolve_timeout_secs),
        tcp_idle_timeout: Duration::from_secs(cfg.limits.tcp_idle_timeout_secs),
        max_tcp_connections: cfg.limits.max_tcp_connections,
        max_inflight_udp: cfg.limits.max_inflight_udp,
    };
    let metrics = Arc::new(Metrics::default());
    let resolver = Arc::new(Resolver::new(acl, blocklist, cache, Arc::new(upstream), metrics.clone(), limits));

    let mut tasks = Vec::new();
    for addr in &cfg.listen {
        let sa: SocketAddr = addr.parse().map_err(|_| format!("endereço inválido em listen: {addr}"))?;
        let (udp, tcp) = match bind_pair(sa) {
            Ok(p) => p,
            // Servidor sem IPv6: avisa e segue com os outros endereços.
            Err(e) if sa.is_ipv6() && e.raw_os_error() == Some(97) => {
                tracing::warn!(%addr, "IPv6 indisponível neste servidor, ignorando");
                continue;
            }
            Err(e) => return Err(format!("não consegui abrir {addr}: {e}")),
        };
        tracing::info!(%addr, "escutando UDP e TCP");
        tasks.push(tokio::spawn(server::serve_udp(Arc::new(udp), resolver.clone())));
        tasks.push(tokio::spawn(server::serve_tcp(tcp, resolver.clone())));
    }
    if tasks.is_empty() {
        return Err("nenhum endereço de escuta pôde ser aberto".into());
    }
    if let Some(addr) = &cfg.stats_listen {
        let l = TcpListener::bind(addr).await.map_err(|e| format!("não consegui abrir estatísticas em {addr}: {e}"))?;
        tracing::info!(%addr, "estatísticas em HTTP");
        tasks.push(tokio::spawn(metrics::serve(l, metrics)));
    }
    tracing::info!(dnssec = validating, bloqueados = resolver.blocklist.len(), "Revolution DNS no ar");

    tokio::signal::ctrl_c().await.map_err(|e| e.to_string())?;
    tracing::info!("encerrando");
    Ok(())
}

async fn print_stats(addr: &str) -> Result<(), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = tokio::net::TcpStream::connect(addr)
        .await
        .map_err(|e| format!("não consegui conectar nas estatísticas em {addr}: {e}"))?;
    s.write_all(b"GET /unbound HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .map_err(|e| e.to_string())?;
    let mut resp = String::new();
    s.read_to_string(&mut resp).await.map_err(|e| e.to_string())?;
    let body = resp.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    print!("{body}");
    Ok(())
}

/// Abre UDP e TCP no endereço. Em IPv6 marca "só IPv6", para poder escutar em
/// 0.0.0.0 e [::] na mesma porta, e aumenta o buffer UDP para aguentar picos.
fn bind_pair(addr: SocketAddr) -> std::io::Result<(UdpSocket, TcpListener)> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = if addr.is_ipv6() { Domain::IPV6 } else { Domain::IPV4 };

    let u = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if addr.is_ipv6() {
        u.set_only_v6(true)?;
    }
    let _ = u.set_recv_buffer_size(8 * 1024 * 1024);
    u.set_nonblocking(true)?;
    u.bind(&addr.into())?;

    let t = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if addr.is_ipv6() {
        t.set_only_v6(true)?;
    }
    t.set_reuse_address(true)?;
    t.set_nonblocking(true)?;
    t.bind(&addr.into())?;
    t.listen(1024)?;

    Ok((UdpSocket::from_std(u.into())?, TcpListener::from_std(t.into())?))
}
