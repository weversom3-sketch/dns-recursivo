//! Testes das funções que igualam o Unbound da TV box de produção:
//! dnstap, serve-expired, minimal-responses e rrset-roundrobin.

use async_trait::async_trait;
use revolution_dns::acl::Acl;
use revolution_dns::blocklist::Blocklist;
use revolution_dns::cache::{Cache, CacheConfig};
use revolution_dns::dnstap::{self, Dnstap};
use revolution_dns::metrics::Metrics;
use revolution_dns::server::{serve_tcp, serve_udp, Limits, OpcoesResposta, Resolver};
use revolution_dns::upstream::{Answer, Upstream};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, NS};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use std::net::SocketAddr;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket, UnixListener};

struct Falso {
    chamadas: AtomicUsize,
    falhar: AtomicBool,
    ttl: u32,
    seguro: bool,
}

#[async_trait]
impl Upstream for Falso {
    async fn resolve(&self, q: Query, _do: bool) -> Answer {
        self.chamadas.fetch_add(1, Ordering::SeqCst);
        if self.falhar.load(Ordering::SeqCst) {
            return Answer::servfail();
        }
        let n = q.name().clone();
        let answers = (1..=3)
            .map(|i| {
                let mut r = Record::from_rdata(n.clone(), self.ttl, RData::A(A::new(192, 0, 2, i)));
                if self.seguro {
                    r.proof = hickory_proto::dnssec::Proof::Secure;
                }
                r
            })
            .collect();
        let ns = Record::from_rdata(
            Name::from_str("exemplo.com.").unwrap(),
            self.ttl,
            RData::NS(NS(Name::from_str("ns1.exemplo.com.").unwrap())),
        );
        Answer { rcode: ResponseCode::NoError, answers, authority: vec![ns], ttl: Duration::from_secs(self.ttl as u64) }
    }
}

async fn subir(falso: Arc<Falso>, cache: CacheConfig, resp: OpcoesResposta, dnstap: Option<Dnstap>) -> SocketAddr {
    let resolver = Arc::new(
        Resolver::new(
            Acl::parse(&["127.0.0.0/8".to_string()]).unwrap(),
            Blocklist::default(),
            Cache::new(cache),
            falso,
            Arc::new(Metrics::default()),
            Limits::default(),
        )
        .com_respostas(resp)
        .com_dnstap(dnstap),
    );
    let udp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = udp.local_addr().unwrap();
    let tcp = TcpListener::bind(addr).await.unwrap();
    tokio::spawn(serve_udp(Arc::new(udp), resolver.clone()));
    tokio::spawn(serve_tcp(tcp, resolver));
    addr
}

async fn consultar(addr: SocketAddr, nome: &str) -> (Message, Vec<u8>, SocketAddr) {
    consultar_do(addr, nome, false).await
}

async fn consultar_do(addr: SocketAddr, nome: &str, dnssec_ok: bool) -> (Message, Vec<u8>, SocketAddr) {
    let mut m = Message::new(4242, MessageType::Query, OpCode::Query);
    m.metadata.recursion_desired = true;
    if dnssec_ok {
        let mut e = hickory_proto::op::Edns::new();
        e.set_max_payload(1232);
        e.set_dnssec_ok(true);
        m.set_edns(e);
    }
    m.add_query(Query::query(Name::from_str(nome).unwrap(), RecordType::A));
    let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let eu = s.local_addr().unwrap();
    s.send_to(&m.to_vec().unwrap(), addr).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let (n, _) = tokio::time::timeout(Duration::from_secs(5), s.recv_from(&mut buf)).await.unwrap().unwrap();
    (Message::from_vec(&buf[..n]).unwrap(), buf[..n].to_vec(), eu)
}

fn falso(ttl: u32) -> Arc<Falso> {
    Arc::new(Falso { chamadas: AtomicUsize::new(0), falhar: AtomicBool::new(false), ttl, seguro: false })
}

#[tokio::test]
async fn serve_expired_responde_com_a_vencida_quando_a_internet_falha() {
    let f = falso(1);
    let cache = CacheConfig { serve_expired: true, serve_expired_ttl: Duration::from_secs(3600), ..Default::default() };
    let resp = OpcoesResposta { espera_antes_de_vencida: Duration::from_millis(200), ..Default::default() };
    let addr = subir(f.clone(), cache, resp, None).await;
    let (r, _, _) = consultar(addr, "site.exemplo.com.").await;
    assert_eq!(r.answers.len(), 3);
    tokio::time::sleep(Duration::from_millis(1200)).await;
    f.falhar.store(true, Ordering::SeqCst);
    let (r, _, _) = consultar(addr, "site.exemplo.com.").await;
    assert_eq!(r.metadata.response_code, ResponseCode::NoError);
    assert_eq!(r.answers.len(), 3, "deve vir a resposta vencida");
    assert!(r.answers.iter().all(|a| a.ttl == 30));
    assert_eq!(f.chamadas.load(Ordering::SeqCst), 2, "tentou a resposta nova antes");
}

#[tokio::test]
async fn sem_serve_expired_a_falha_vira_servfail() {
    let f = falso(1);
    let addr = subir(f.clone(), CacheConfig::default(), OpcoesResposta::default(), None).await;
    consultar(addr, "site.exemplo.com.").await;
    tokio::time::sleep(Duration::from_millis(1200)).await;
    f.falhar.store(true, Ordering::SeqCst);
    let (r, _, _) = consultar(addr, "site.exemplo.com.").await;
    assert_eq!(r.metadata.response_code, ResponseCode::ServFail);
}

#[tokio::test]
async fn respostas_minimas_e_rodizio() {
    let f = falso(300);
    let resp = OpcoesResposta { minimas: true, rodizio: true, ..Default::default() };
    let addr = subir(f.clone(), CacheConfig::default(), resp, None).await;
    let mut primeiros = std::collections::HashSet::new();
    for _ in 0..3 {
        let (r, _, _) = consultar(addr, "rr.exemplo.com.").await;
        assert!(r.authorities.is_empty(), "minimal-responses: sem autoridade");
        assert_eq!(r.answers.len(), 3);
        if let RData::A(a) = &r.answers[0].data {
            primeiros.insert(a.0);
        }
    }
    assert_eq!(primeiros.len(), 3, "cada resposta começa por um IP diferente");
}

#[tokio::test]
async fn sem_minimas_vai_a_autoridade() {
    let f = falso(300);
    let addr = subir(f, CacheConfig::default(), OpcoesResposta::default(), None).await;
    let (r, _, _) = consultar(addr, "x.exemplo.com.").await;
    assert_eq!(r.authorities.len(), 1);
}

#[tokio::test]
async fn bit_ad_quando_o_dnssec_validou_e_o_cliente_pediu() {
    let f = Arc::new(Falso { chamadas: AtomicUsize::new(0), falhar: AtomicBool::new(false), ttl: 300, seguro: true });
    let addr = subir(f, CacheConfig::default(), OpcoesResposta::default(), None).await;
    let (r, _, _) = consultar_do(addr, "seguro.exemplo.com.", true).await;
    assert!(r.metadata.authentic_data, "com DO e tudo validado: AD");
    let (r, _, _) = consultar_do(addr, "seguro.exemplo.com.", false).await;
    assert!(!r.metadata.authentic_data, "sem DO: sem AD");
    let addr2 = subir(falso(300), CacheConfig::default(), OpcoesResposta::default(), None).await;
    let (r, _, _) = consultar_do(addr2, "inseguro.exemplo.com.", true).await;
    assert!(!r.metadata.authentic_data, "sem validação: sem AD");
}

#[tokio::test]
async fn dnstap_manda_a_resposta_ao_leitor() {
    let dir = std::env::temp_dir().join(format!("revdns-dnstap-{}", std::process::id()));
    let _ = std::fs::create_dir_all(&dir);
    let sock = dir.join("dnstap.sock");
    let _ = std::fs::remove_file(&sock);
    let leitor = UnixListener::bind(&sock).unwrap();

    // Leitor dnstap mínimo: READY -> ACCEPT, START, e devolve o primeiro quadro de dados.
    let (tx, rx) = tokio::sync::oneshot::channel::<Vec<u8>>();
    tokio::spawn(async move {
        let (mut c, _) = leitor.accept().await.unwrap();
        assert_eq!(dnstap::ler_controle(&mut c).await.unwrap(), 4, "READY");
        c.write_all(&dnstap::quadro_controle(1, true)).await.unwrap(); // ACCEPT
        assert_eq!(dnstap::ler_controle(&mut c).await.unwrap(), 2, "START");
        let mut b4 = [0u8; 4];
        c.read_exact(&mut b4).await.unwrap();
        let mut d = vec![0u8; u32::from_be_bytes(b4) as usize];
        c.read_exact(&mut d).await.unwrap();
        let _ = tx.send(d);
    });

    let dt = Dnstap::iniciar(sock.to_string_lossy().into_owned(), None);
    tokio::time::sleep(Duration::from_millis(300)).await; // dá tempo de conectar
    let addr = subir(falso(300), CacheConfig::default(), OpcoesResposta::default(), Some(dt)).await;
    let (_, bruto, eu) = consultar(addr, "tap.exemplo.com.").await;

    let d = tokio::time::timeout(Duration::from_secs(5), rx).await.unwrap().unwrap();
    let topo = campos(&d);
    let m = campos(&topo[&14][0]);
    assert_eq!(u(&m[&1][0]), 6, "CLIENT_RESPONSE");
    assert_eq!(m[&4][0], vec![127, 0, 0, 1]);
    assert_eq!(u(&m[&6][0]), eu.port() as u64);
    assert_eq!(u(&m[&7][0]), addr.port() as u64);
    assert_eq!(m[&14][0], bruto, "a mensagem é a resposta que o cliente recebeu");
    let _ = std::fs::remove_dir_all(&dir);
}

// Decodificador protobuf mínimo para o teste.
fn varint(b: &[u8], i: &mut usize) -> u64 {
    let (mut v, mut s) = (0u64, 0);
    loop {
        let x = b[*i];
        *i += 1;
        v |= ((x & 0x7f) as u64) << s;
        if x < 0x80 {
            return v;
        }
        s += 7;
    }
}
fn campos(b: &[u8]) -> std::collections::HashMap<u32, Vec<Vec<u8>>> {
    let mut out: std::collections::HashMap<u32, Vec<Vec<u8>>> = Default::default();
    let mut i = 0;
    while i < b.len() {
        let k = varint(b, &mut i);
        let v = match k & 7 {
            0 => varint(b, &mut i).to_le_bytes().to_vec(),
            2 => {
                let n = varint(b, &mut i) as usize;
                i += n;
                b[i - n..i].to_vec()
            }
            5 => {
                i += 4;
                b[i - 4..i].to_vec()
            }
            t => panic!("tipo {t}"),
        };
        out.entry((k >> 3) as u32).or_default().push(v);
    }
    out
}
fn u(v: &[u8]) -> u64 {
    let mut a = [0u8; 8];
    a[..v.len().min(8)].copy_from_slice(&v[..v.len().min(8)]);
    u64::from_le_bytes(a)
}
