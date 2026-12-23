// Alocador mais rápido que o padrão (importante no binário estático com musl).
#[cfg(target_pointer_width = "64")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use revolution_dns::acl::Acl;
use revolution_dns::blocklist::Blocklist;
use revolution_dns::cache::{Cache, CacheConfig};
use revolution_dns::config::Config;
use revolution_dns::metrics::{self, Metrics};
use revolution_dns::dnstap::Dnstap;
use revolution_dns::server::{self, Limits, OpcoesResposta, Regras, Resolver};
use hickory_proto::rr::Name;
use revolution_dns::motor::{self, Motor};
use revolution_dns::upstream::{ipv6_sai, ROOT_HINTS};
use std::net::{IpAddr, SocketAddr};
use std::collections::HashSet;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, UdpSocket};

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info,hickory_proto=error".into()),
        )
        .init();
    if let Err(e) = run().await {
        tracing::error!("{e}");
        std::process::exit(1);
    }
}

/// Quanto esperar a resposta de uma raiz por IPv6.
const PRAZO_IPV6: Duration = Duration::from_secs(2);

/// Confere o IPv6 a cada 30 segundos e liga/desliga no motor. Só troca depois de
/// duas conferências iguais seguidas, para uma perda isolada não mexer em nada.
async fn vigiar_ipv6(u: Arc<Motor>, raizes: Vec<IpAddr>) {
    let mut anterior = u.ipv6_em_uso();
    loop {
        tokio::time::sleep(Duration::from_secs(30)).await;
        let agora = ipv6_sai(&raizes, PRAZO_IPV6).await;
        if agora != u.ipv6_em_uso() && agora == anterior {
            u.usar_ipv6(agora);
            if agora { tracing::warn!("IPv6 voltou a sair; usando IPv6 com os servidores lá fora") } else { tracing::warn!("IPv6 não sai para a internet; usando só IPv4 com os servidores lá fora") }
        }
        anterior = agora;
    }
}

async fn run() -> Result<(), String> {
    let args: Vec<String> = std::env::args().collect();
    // `revolution-dns stats [endereço]` imprime as estatísticas no formato do
    // `unbound-control stats_noreset`.
    // `revolution-dns consultar NOME [IP:PORTA]`: faz uma consulta e mostra a resposta.
    // Usado pelo instalador para conferir se o DNS respondeu antes de desligar o Unbound.
    // `revolution-dns validar ARQUIVO`: confere a configuração sem ligar o DNS.
    if args.get(1).map(String::as_str) == Some("validar") {
        let arq = args.get(2).ok_or("uso: revolution-dns validar ARQUIVO")?;
        let cfg = Config::from_file(arq)?;
        let r = ler_regras(&cfg)?;
        println!("{arq}: configuração válida ({} redes liberadas, {} domínios bloqueados)", r.acl.len(), r.blocklist.len());
        return Ok(());
    }
    if args.get(1).map(String::as_str) == Some("consultar") {
        let nome = args.get(2).ok_or("uso: revolution-dns consultar NOME [IP:PORTA]")?;
        let addr = args.get(3).map(String::as_str).unwrap_or("127.0.0.1:53");
        return consultar(nome, addr).await;
    }
    if args.get(1).map(String::as_str) == Some("stats") {
        let addr = args.get(2).map(String::as_str).unwrap_or("127.0.0.1:9153");
        return print_stats(addr).await;
    }
    let path = args.get(1).cloned().unwrap_or_else(|| "config.toml".into());
    // Antes de tudo: sem isto, um SIGHUP durante a partida (até 2 s conferindo o IPv6) encerraria o programa.
    // O que chegar agora fica guardado e vira uma releitura assim que o DNS estiver montado.
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).map_err(|e| e.to_string())?;
    let cfg = Config::from_file(&path)?;

    let Regras { acl, blocklist } = ler_regras(&cfg)?;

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
    let inseguros = cfg
        .recursor
        .dominios_inseguros
        .iter()
        .map(|d| Name::from_ascii(d).map(|n| n.to_lowercase()).map_err(|_| format!("domínio inválido em dominios_inseguros: {d}")))
        .collect::<Result<_, _>>()?;
    let validating = cfg.recursor.dnssec;
    let opcoes = motor::Opcoes {
        dnssec: validating,
        embaralhar: cfg.recursor.case_randomization,
        proibidas: deny_servers,
        inseguros,
        cache: cfg.recursor.record_cache_size,
        ..motor::Opcoes::novas(roots)
    };
    let raizes_v6: Vec<IpAddr> = opcoes.raizes.iter().copied().filter(IpAddr::is_ipv6).collect();
    let ipv6_auto = match cfg.recursor.ipv6.as_str() {
        "auto" => true,
        "sim" | "nao" => false,
        outro => return Err(format!("[recursor] ipv6 = \"{outro}\": use \"auto\", \"sim\" ou \"nao\"")),
    };
    let ipv6_inicial = match cfg.recursor.ipv6.as_str() {
        "sim" => true,
        "nao" => false,
        _ => ipv6_sai(&raizes_v6, PRAZO_IPV6).await,
    };
    tracing::info!(ipv6 = ipv6_inicial, modo = %cfg.recursor.ipv6, "IPv6 para os servidores lá fora");
    if cfg.recursor.motor != "proprio" {
        tracing::warn!(motor = %cfg.recursor.motor, "a opção motor não existe mais: só há o motor próprio");
    }
    let upstream = Arc::new(Motor::novo(opcoes, ipv6_inicial));
    if ipv6_auto {
        tokio::spawn(vigiar_ipv6(upstream.clone(), raizes_v6));
    }
    let f = upstream.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let n = f.faxina();
            let [crus, zonas, estados] = f.guardados();
            tracing::debug!(n, crus, zonas, estados, "faxina do motor");
        }
    });

    let cache = Cache::new(CacheConfig {
        max_entries: cfg.cache.max_entries,
        min_ttl: Duration::from_secs(cfg.cache.min_ttl),
        max_ttl: Duration::from_secs(cfg.cache.max_ttl),
        negative_max_ttl: Duration::from_secs(cfg.cache.negative_max_ttl),
        serve_expired: cfg.cache.serve_expired,
        serve_expired_ttl: Duration::from_secs(cfg.cache.serve_expired_ttl),
        serve_expired_reply_ttl: cfg.cache.serve_expired_reply_ttl,
        prefetch: cfg.cache.prefetch,
    });
    let limits = Limits {
        resolve_timeout: Duration::from_secs(cfg.limits.resolve_timeout_secs),
        tcp_idle_timeout: Duration::from_secs(cfg.limits.tcp_idle_timeout_secs),
        max_tcp_connections: cfg.limits.max_tcp_connections,
        max_inflight_udp: cfg.limits.max_inflight_udp,
    };
    let metrics = Arc::new(Metrics::default());
    let dnstap = cfg.dnstap.as_ref().map(|d| {
        tracing::info!(socket = %d.socket, "dnstap ligado");
        Dnstap::iniciar(d.socket.clone(), d.identidade.clone())
    });
    if let Some(d) = &dnstap {
        // Copia os contadores do dnstap para as estatísticas.
        let (c, m) = (d.contadores.clone(), metrics.clone());
        tokio::spawn(async move {
            loop {
                m.dnstap_enviadas.store(c.enviadas.load(Ordering::Relaxed), Ordering::Relaxed);
                m.dnstap_descartadas.store(c.descartadas.load(Ordering::Relaxed), Ordering::Relaxed);
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });
    }
    let respostas = OpcoesResposta {
        minimas: cfg.respostas.minimas,
        rodizio: cfg.respostas.rodizio,
        espera_antes_de_vencida: Duration::from_millis(cfg.cache.serve_expired_client_timeout_ms),
    };
    let resolver = Arc::new(
        Resolver::new(acl, blocklist, cache, upstream, metrics.clone(), limits)
            .com_respostas(respostas)
            .com_dnstap(dnstap),
    );

    contar_regras(&resolver);
    // SIGHUP (systemctl reload): relê as redes e os bloqueios sem reiniciar nem perder o cache.
    // Com erro no arquivo, continua com as regras que já valiam.
    let (r, arq) = (resolver.clone(), path.clone());
    tokio::spawn(async move {
        while hup.recv().await.is_some() {
            match Config::from_file(&arq).and_then(|c| ler_regras(&c)) {
                Ok(novas) => {
                    r.trocar_regras(novas);
                    contar_regras(&r);
                    r.metrics.recargas.fetch_add(1, Ordering::Relaxed);
                    let g = r.regras();
                    tracing::info!(redes = g.acl.len(), bloqueados = g.blocklist.len(), "redes e bloqueios relidos (as outras opções só mudam reiniciando)");
                }
                Err(e) => tracing::error!("não reli a configuração, continuo com as regras de antes: {e}"),
            }
        }
    });

    let r = resolver.clone();
    tokio::spawn(async move { loop { tokio::time::sleep(Duration::from_secs(30)).await; r.cache.faxina(std::time::Instant::now()); } });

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
    if let Some(porta) = cfg.listen_automatic {
        let mut ja = HashSet::new();
        let n = escutar_automatico(porta, &resolver, &mut ja)?;
        if n == 0 {
            return Err(format!("não consegui abrir a porta {porta} em nenhum IP da máquina (veja os avisos acima)"));
        }
        tracing::info!(porta, enderecos = n, "escutando em cada IP da máquina (automático)");
        let r2 = resolver.clone();
        tasks.push(tokio::spawn(async move {
            loop {
                // A cada segundo: quando o IP compartilhado (keepalived) chega, já começa a atender.
                tokio::time::sleep(Duration::from_secs(1)).await;
                let _ = escutar_automatico(porta, &r2, &mut ja);
            }
        }));
    }
    if tasks.is_empty() {
        return Err("nenhum endereço de escuta pôde ser aberto".into());
    }
    if let Some(addr) = &cfg.stats_listen {
        let l = TcpListener::bind(addr).await.map_err(|e| format!("não consegui abrir estatísticas em {addr}: {e}"))?;
        tracing::info!(%addr, "estatísticas em HTTP");
        tasks.push(tokio::spawn(metrics::serve(l, metrics)));
    }
    tracing::info!(dnssec = validating, bloqueados = resolver.regras().blocklist.len(), "Revolution DNS no ar");

    tokio::signal::ctrl_c().await.map_err(|e| e.to_string())?;
    tracing::info!("encerrando");
    Ok(())
}

fn ler_regras(cfg: &Config) -> Result<Regras, String> {
    let acl = Acl::parse(&cfg.acl.allow)?;
    let blocklist = match &cfg.blocklist.file {
        Some(f) => Blocklist::from_file(f).map_err(|e| format!("não consegui ler a lista de bloqueio {f}: {e}"))?,
        None => Blocklist::default(),
    };
    Ok(Regras { acl, blocklist })
}

fn contar_regras(r: &Resolver) {
    let g = r.regras();
    r.metrics.redes.store(g.acl.len() as u64, Ordering::Relaxed);
    r.metrics.bloqueados.store(g.blocklist.len() as u64, Ordering::Relaxed);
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

/// Abre UDP e TCP na porta em cada IP da máquina ainda não aberto, para responder
/// pelo mesmo IP em que a consulta chegou (equivale ao interface-automatic do Unbound).
/// Chamada a cada segundo, para pegar logo um IP que o keepalived acabou de pôr na máquina.
/// IPv6 de enlace (fe80::) fica de fora. Devolve quantos endereços estão abertos.
fn escutar_automatico(porta: u16, resolver: &Arc<Resolver>, ja: &mut HashSet<IpAddr>) -> Result<usize, String> {
    let ifs = if_addrs::get_if_addrs().map_err(|e| format!("não consegui listar os IPs da máquina: {e}"))?;
    let mut ips: Vec<IpAddr> = ifs
        .into_iter()
        .map(|i| i.ip())
        .filter(|ip| !matches!(ip, IpAddr::V6(v6) if (v6.segments()[0] & 0xffc0) == 0xfe80))
        .collect();
    ips.sort();
    ips.dedup();
    for ip in ips {
        if ja.contains(&ip) {
            continue;
        }
        let sa = SocketAddr::new(ip, porta);
        match bind_pair(sa) {
            Ok((udp, tcp)) => {
                tracing::info!(addr = %sa, "escutando");
                tokio::spawn(server::serve_udp(Arc::new(udp), resolver.clone()));
                tokio::spawn(server::serve_tcp(tcp, resolver.clone()));
                ja.insert(ip);
            }
            Err(e) => {
                // Avisa uma vez por endereço, para o log não encher a cada segundo.
                static AVISADOS: std::sync::OnceLock<std::sync::Mutex<HashSet<SocketAddr>>> = std::sync::OnceLock::new();
                let mut av = AVISADOS.get_or_init(Default::default).lock().unwrap();
                if av.insert(sa) {
                    tracing::warn!(addr = %sa, %e, "não consegui abrir (tento de novo a cada segundo)");
                }
            }
        }
    }
    Ok(ja.len())
}

async fn consultar(nome: &str, addr: &str) -> Result<(), String> {
    use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
    use hickory_proto::rr::{Name, RecordType};
    use std::str::FromStr;
    let mut nome = nome.to_string();
    if !nome.ends_with('.') {
        nome.push('.');
    }
    let destino: SocketAddr = addr.parse().map_err(|_| format!("endereço inválido: {addr}"))?;
    let mut m = Message::new(rand_id(), MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_str(&nome).map_err(|e| e.to_string())?, RecordType::A));
    let local = if destino.is_ipv6() { "[::]:0" } else { "0.0.0.0:0" };
    let s = UdpSocket::bind(local).await.map_err(|e| e.to_string())?;
    s.send_to(&m.to_vec().map_err(|e| e.to_string())?, destino).await.map_err(|e| e.to_string())?;
    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(10), s.recv_from(&mut buf))
        .await
        .map_err(|_| "sem resposta em 10 segundos".to_string())?
        .map_err(|e| e.to_string())?;
    let r = Message::from_vec(&buf[..n]).map_err(|e| e.to_string())?;
    println!("{} {}", nome, r.metadata.response_code);
    for a in &r.answers {
        println!("{a}");
    }
    if r.metadata.response_code == ResponseCode::NoError && !r.answers.is_empty() {
        Ok(())
    } else {
        Err(format!("resposta sem endereço ({})", r.metadata.response_code))
    }
}

fn rand_id() -> u16 {
    (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap_or_default().subsec_nanos() & 0xffff) as u16
}
