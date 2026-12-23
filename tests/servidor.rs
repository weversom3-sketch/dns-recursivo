//! Testes de ponta a ponta: sobe o servidor de verdade (UDP e TCP em 127.0.0.1)
//! com um resolvedor falso no lugar do recursor, já que aqui não há acesso aos
//! servidores raiz.

use async_trait::async_trait;
use revolution_dns::acl::Acl;
use revolution_dns::blocklist::Blocklist;
use revolution_dns::cache::{Cache, CacheConfig};
use revolution_dns::metrics::Metrics;
use revolution_dns::server::{serve_tcp, serve_udp, Limits, Regras, Resolver, Transport};
use revolution_dns::upstream::{Answer, Upstream};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, SOA, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

struct Falso {
    chamadas: AtomicUsize,
    atraso: Duration,
}

#[async_trait]
impl Upstream for Falso {
    async fn resolve(&self, q: Query, _do: bool) -> Answer {
        self.chamadas.fetch_add(1, Ordering::SeqCst);
        tokio::time::sleep(self.atraso).await;
        let name = q.name().clone();
        let host = name.to_ascii();
        if host.starts_with("nao-existe") {
            let zone = Name::from_str("exemplo.com.").unwrap();
            let soa = SOA::new(Name::from_str("ns1.exemplo.com.").unwrap(), Name::from_str("h.exemplo.com.").unwrap(), 1, 3600, 600, 86400, 60);
            return Answer {
                rcode: ResponseCode::NXDomain,
                answers: vec![],
                authority: vec![Record::from_rdata(zone, 3600, RData::SOA(soa))],
                ttl: Duration::from_secs(60),
            };
        }
        if host.starts_with("grande") {
            let recs = (0..30)
                .map(|i| Record::from_rdata(name.clone(), 300, RData::TXT(TXT::try_new(std::iter::once(format!("registro de texto numero {i} ...................").into_bytes())).unwrap())))
                .collect();
            return Answer { rcode: ResponseCode::NoError, answers: recs, authority: vec![], ttl: Duration::from_secs(300) };
        }
        let rec = Record::from_rdata(name, 300, RData::A(A::new(192, 0, 2, 10)));
        Answer { rcode: ResponseCode::NoError, answers: vec![rec], authority: vec![], ttl: Duration::from_secs(300) }
    }
}

struct Ambiente {
    addr: SocketAddr,
    falso: Arc<Falso>,
    metrics: Arc<Metrics>,
}

async fn subir(allow: &[&str], bloqueados: &[&str], atraso: Duration, limits: Limits) -> Ambiente {
    let falso = Arc::new(Falso { chamadas: AtomicUsize::new(0), atraso });
    let metrics = Arc::new(Metrics::default());
    let acl = Acl::parse(&allow.iter().map(|s| s.to_string()).collect::<Vec<_>>()).unwrap();
    let resolver = Arc::new(Resolver::new(
        acl,
        Blocklist::new(bloqueados),
        Cache::new(CacheConfig::default()),
        falso.clone(),
        metrics.clone(),
        limits,
    ));
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    let tcp = TcpListener::bind(addr).await.unwrap();
    tokio::spawn(serve_udp(Arc::new(udp), resolver.clone()));
    tokio::spawn(serve_tcp(tcp, resolver));
    Ambiente { addr, falso, metrics }
}

fn consulta(nome: &str, tipo: RecordType, edns: bool) -> Vec<u8> {
    let mut m = Message::new(rand_id(), MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    m.add_query(Query::query(Name::from_str(nome).unwrap(), tipo));
    if edns {
        let mut e = Edns::new();
        e.set_max_payload(1232);
        m.set_edns(e);
    }
    m.to_vec().unwrap()
}

fn rand_id() -> u16 {
    use std::time::SystemTime;
    (SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap().subsec_nanos() & 0xffff) as u16
}

async fn udp(addr: SocketAddr, pkt: &[u8]) -> Message {
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(pkt, addr).await.unwrap();
    let mut buf = vec![0u8; 65535];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), s.recv_from(&mut buf)).await.expect("sem resposta").unwrap();
    let resp = Message::from_vec(&buf[..n]).unwrap();
    assert_eq!(resp.metadata.id, Message::from_vec(pkt).unwrap().metadata.id);
    resp
}

async fn tcp(addr: SocketAddr, pkt: &[u8]) -> Message {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let mut framed = (pkt.len() as u16).to_be_bytes().to_vec();
    framed.extend_from_slice(pkt);
    s.write_all(&framed).await.unwrap();
    let mut len = [0u8; 2];
    s.read_exact(&mut len).await.unwrap();
    let mut buf = vec![0u8; u16::from_be_bytes(len) as usize];
    s.read_exact(&mut buf).await.unwrap();
    Message::from_vec(&buf).unwrap()
}

#[tokio::test]
async fn resolve_e_usa_cache() {
    let a = subir(&["127.0.0.0/8"], &[], Duration::ZERO, Limits::default()).await;
    let r1 = udp(a.addr, &consulta("www.exemplo.com.", RecordType::A, true)).await;
    assert_eq!(r1.metadata.response_code, ResponseCode::NoError);
    assert!(r1.metadata.recursion_available);
    assert_eq!(r1.answers.len(), 1);
    assert!(r1.edns.is_some(), "deve responder com EDNS");
    let r2 = udp(a.addr, &consulta("WWW.exemplo.com.", RecordType::A, true)).await;
    assert_eq!(r2.answers.len(), 1);
    assert_eq!(a.falso.chamadas.load(Ordering::SeqCst), 1, "a segunda consulta deve vir do cache");
    assert!(a.metrics.to_json().contains("\"cache_hits\":1"));
}

#[tokio::test]
async fn recusa_quem_esta_fora_da_acl() {
    let a = subir(&["10.0.0.0/8"], &[], Duration::ZERO, Limits::default()).await;
    let r = udp(a.addr, &consulta("www.exemplo.com.", RecordType::A, false)).await;
    assert_eq!(r.metadata.response_code, ResponseCode::Refused);
    assert!(r.answers.is_empty());
    let r = tcp(a.addr, &consulta("www.exemplo.com.", RecordType::A, false)).await;
    assert_eq!(r.metadata.response_code, ResponseCode::Refused);
    assert_eq!(a.falso.chamadas.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn bloqueia_dominio_listado() {
    let a = subir(&["127.0.0.1"], &["bloqueado.com"], Duration::ZERO, Limits::default()).await;
    let r = udp(a.addr, &consulta("cdn.bloqueado.com.", RecordType::A, false)).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
    assert_eq!(a.falso.chamadas.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn nxdomain_com_soa_e_cache_negativo() {
    let a = subir(&["127.0.0.1"], &[], Duration::ZERO, Limits::default()).await;
    for _ in 0..2 {
        let r = udp(a.addr, &consulta("nao-existe.exemplo.com.", RecordType::A, false)).await;
        assert_eq!(r.metadata.response_code, ResponseCode::NXDomain);
        assert_eq!(r.authorities.len(), 1, "deve trazer o SOA");
    }
    assert_eq!(a.falso.chamadas.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn resposta_grande_trunca_no_udp_e_vai_inteira_no_tcp() {
    let a = subir(&["127.0.0.1"], &[], Duration::ZERO, Limits::default()).await;
    let r = udp(a.addr, &consulta("grande.exemplo.com.", RecordType::TXT, false)).await;
    assert!(r.metadata.truncation);
    assert!(r.answers.is_empty());
    let r = tcp(a.addr, &consulta("grande.exemplo.com.", RecordType::TXT, false)).await;
    assert!(!r.metadata.truncation);
    assert_eq!(r.answers.len(), 30);
}

#[tokio::test]
async fn outra_classe_e_recusada_mesmo_com_o_nome_em_cache() {
    let a = subir(&["127.0.0.0/8"], &[], Duration::ZERO, Limits::default()).await;
    assert_eq!(udp(a.addr, &consulta("www.exemplo.com.", RecordType::A, false)).await.answers.len(), 1);
    let mut q = Query::query(Name::from_str("www.exemplo.com.").unwrap(), RecordType::A);
    q.set_query_class(hickory_proto::rr::DNSClass::CH);
    let mut m = Message::new(7, MessageType::Query, OpCode::Query);
    m.add_query(q);
    let r = udp(a.addr, &m.to_vec().unwrap()).await;
    assert_eq!((r.metadata.response_code, r.answers.len(), a.falso.chamadas.load(Ordering::SeqCst)), (ResponseCode::Refused, 0, 1));
}

#[tokio::test]
async fn any_e_axfr_nao_sao_atendidos() {
    let a = subir(&["127.0.0.1"], &[], Duration::ZERO, Limits::default()).await;
    let r = udp(a.addr, &consulta("exemplo.com.", RecordType::ANY, false)).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NotImp);
    let r = tcp(a.addr, &consulta("exemplo.com.", RecordType::AXFR, false)).await;
    assert_eq!(r.metadata.response_code, ResponseCode::Refused);
    assert_eq!(a.falso.chamadas.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn consultas_iguais_simultaneas_viram_uma_so() {
    let a = subir(&["127.0.0.1"], &[], Duration::from_millis(200), Limits::default()).await;
    let mut tarefas = Vec::new();
    for _ in 0..50 {
        let addr = a.addr;
        tarefas.push(tokio::spawn(async move { udp(addr, &consulta("popular.exemplo.com.", RecordType::A, false)).await }));
    }
    for t in tarefas {
        assert_eq!(t.await.unwrap().answers.len(), 1);
    }
    assert_eq!(a.falso.chamadas.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn demora_demais_vira_servfail() {
    let limits = Limits { resolve_timeout: Duration::from_millis(100), ..Limits::default() };
    let a = subir(&["127.0.0.1"], &[], Duration::from_secs(2), limits).await;
    let r = udp(a.addr, &consulta("lento.exemplo.com.", RecordType::A, false)).await;
    assert_eq!(r.metadata.response_code, ResponseCode::ServFail);
}

#[tokio::test]
async fn lixo_e_ignorado() {
    let a = subir(&["127.0.0.1"], &[], Duration::ZERO, Limits::default()).await;
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    s.send_to(&[1, 2, 3], a.addr).await.unwrap();
    // o servidor continua respondendo normalmente depois disso
    let r = udp(a.addr, &consulta("ok.exemplo.com.", RecordType::A, false)).await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert!(a.metrics.to_json().contains("\"malformed\":1"));
}

#[tokio::test]
async fn trocar_regras_vale_na_hora_e_mantem_o_cache() {
    let falso = Arc::new(Falso { chamadas: AtomicUsize::new(0), atraso: Duration::ZERO });
    let r = Arc::new(Resolver::new(Acl::parse(&["127.0.0.1".into()]).unwrap(), Blocklist::default(), Cache::new(CacheConfig::default()), falso.clone(), Arc::new(Metrics::default()), Limits::default()));
    let ip = "127.0.0.1".parse().unwrap();
    let perguntar = |n: &'static str| { let r = r.clone(); async move { Message::from_vec(&r.handle(ip, &consulta(n, RecordType::A, false), Transport::Udp).await.unwrap()).unwrap().metadata.response_code } };
    assert_eq!(perguntar("www.exemplo.com.").await, ResponseCode::NoError);
    r.trocar_regras(Regras { acl: Acl::parse(&["127.0.0.1".into()]).unwrap(), blocklist: Blocklist::new(["exemplo.com"]) });
    assert_eq!(perguntar("www.exemplo.com.").await, ResponseCode::NXDomain, "bloqueia mesmo o que já estava no cache");
    r.trocar_regras(Regras { acl: Acl::parse(&["127.0.0.1".into()]).unwrap(), blocklist: Blocklist::default() });
    assert_eq!(perguntar("www.exemplo.com.").await, ResponseCode::NoError);
    assert_eq!(falso.chamadas.load(Ordering::SeqCst), 1, "o cache continua");
    r.trocar_regras(Regras { acl: Acl::parse(&["10.0.0.0/8".into()]).unwrap(), blocklist: Blocklist::default() });
    assert_eq!(perguntar("www.exemplo.com.").await, ResponseCode::Refused);
}
