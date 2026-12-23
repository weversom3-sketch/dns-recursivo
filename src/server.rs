//! Servidor DNS (UDP e TCP): recebe a consulta, aplica ACL e bloqueios,
//! consulta o cache e, se faltar, o recursor.

use crate::acl::Acl;
use crate::blocklist::Blocklist;
use crate::cache::{Achado, Cache};
use crate::dnstap::{Dnstap, Protocolo};
use crate::metrics::Metrics;
use crate::upstream::{Answer, Upstream};
use hickory_proto::op::{Edns, Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, RecordType};
use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{OnceCell, Semaphore};

/// Tamanho de resposta UDP que anunciamos via EDNS (recomendação do DNS Flag Day 2020).
pub const EDNS_UDP_SIZE: u16 = 1232;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

#[derive(Debug, Clone)]
pub struct Limits {
    /// Tempo máximo esperando o recursor antes de responder SERVFAIL.
    pub resolve_timeout: Duration,
    pub tcp_idle_timeout: Duration,
    pub max_tcp_connections: usize,
    /// Consultas UDP sendo processadas ao mesmo tempo; acima disso, descarta.
    pub max_inflight_udp: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            resolve_timeout: Duration::from_secs(10),
            tcp_idle_timeout: Duration::from_secs(10),
            max_tcp_connections: 1024,
            max_inflight_udp: 10_000,
        }
    }
}

type InflightKey = (String, RecordType, DNSClass, bool);

/// O que pode mudar sem reiniciar (SIGHUP): quem consulta e o que é bloqueado.
pub struct Regras {
    pub acl: Acl,
    pub blocklist: Blocklist,
}

pub struct Resolver {
    regras: RwLock<Arc<Regras>>,
    pub cache: Cache,
    pub upstream: Arc<dyn Upstream>,
    pub metrics: Arc<Metrics>,
    pub limits: Limits,
    pub respostas: OpcoesResposta,
    pub dnstap: Option<Dnstap>,
    /// Consultas iguais que chegam juntas esperam uma única resolução.
    inflight: Mutex<HashMap<InflightKey, Arc<OnceCell<Answer>>>>,
    rodizio: AtomicUsize,
}

/// Como montar as respostas (equivalentes do Unbound entre parênteses).
#[derive(Debug, Clone)]
pub struct OpcoesResposta {
    /// Não manda a seção de autoridade em respostas positivas (minimal-responses).
    pub minimas: bool,
    /// Gira a ordem dos registros de um mesmo nome e tipo (rrset-roundrobin).
    pub rodizio: bool,
    /// Com serve-expired: quanto esperar pela resposta nova antes de entregar a vencida
    /// (serve-expired-client-timeout).
    pub espera_antes_de_vencida: Duration,
}

impl Default for OpcoesResposta {
    fn default() -> Self {
        Self { minimas: false, rodizio: false, espera_antes_de_vencida: Duration::from_millis(1800) }
    }
}

impl Resolver {
    pub fn new(
        acl: Acl,
        blocklist: Blocklist,
        cache: Cache,
        upstream: Arc<dyn Upstream>,
        metrics: Arc<Metrics>,
        limits: Limits,
    ) -> Self {
        Self {
            regras: RwLock::new(Arc::new(Regras { acl, blocklist })),
            cache,
            upstream,
            metrics,
            limits,
            respostas: OpcoesResposta::default(),
            dnstap: None,
            inflight: Mutex::new(HashMap::new()),
            rodizio: AtomicUsize::new(0),
        }
    }

    pub fn regras(&self) -> Arc<Regras> {
        self.regras.read().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// Passa a usar outras redes e outra lista de bloqueio. O cache fica: o bloqueio é conferido antes dele.
    pub fn trocar_regras(&self, r: Regras) {
        *self.regras.write().unwrap_or_else(|e| e.into_inner()) = Arc::new(r);
    }

    pub fn com_respostas(mut self, o: OpcoesResposta) -> Self {
        self.respostas = o;
        self
    }

    pub fn com_dnstap(mut self, d: Option<Dnstap>) -> Self {
        self.dnstap = d;
        self
    }

    /// Processa uma mensagem e devolve a resposta já codificada,
    /// ou `None` quando a mensagem deve ser descartada.
    pub async fn handle(self: &Arc<Self>, src: IpAddr, bytes: &[u8], transport: Transport) -> Option<Vec<u8>> {
        let started = Instant::now();
        let m = &self.metrics;
        match transport {
            Transport::Udp => m.queries_udp.fetch_add(1, Relaxed),
            Transport::Tcp => m.queries_tcp.fetch_add(1, Relaxed),
        };

        let req = match Message::from_vec(bytes) {
            Ok(r) if r.metadata.message_type == MessageType::Query => r,
            _ => {
                m.malformed.fetch_add(1, Relaxed);
                return None;
            }
        };
        if matches!(src, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_none()) {
            m.queries_ipv6.fetch_add(1, Relaxed);
        }
        if let Some(q) = req.queries.first() {
            m.count_query_type(&q.query_type().to_string());
        }
        if let Some(e) = &req.edns {
            m.edns_present.fetch_add(1, Relaxed);
            if e.flags().dnssec_ok {
                m.edns_do.fetch_add(1, Relaxed);
            }
        }

        let mut resp = Message::new(req.metadata.id, MessageType::Response, req.metadata.op_code);
        resp.metadata.recursion_desired = req.metadata.recursion_desired;
        resp.metadata.recursion_available = true;
        resp.queries = req.queries.clone();

        let regras = self.regras();
        if !regras.acl.is_allowed(src) {
            m.refused_acl.fetch_add(1, Relaxed);
            resp.metadata.recursion_available = false;
            resp.metadata.response_code = ResponseCode::Refused;
            return self.finish(resp, 512, started);
        }

        let (udp_limit, dnssec_ok) = match &req.edns {
            Some(edns) => {
                let mut e = Edns::new();
                e.set_max_payload(EDNS_UDP_SIZE);
                e.set_dnssec_ok(edns.flags().dnssec_ok);
                resp.set_edns(e);
                (edns.max_payload().clamp(512, EDNS_UDP_SIZE), edns.flags().dnssec_ok)
            }
            None => (512, false),
        };
        let limit = if transport == Transport::Tcp { u16::MAX } else { udp_limit };

        if req.metadata.op_code != OpCode::Query {
            resp.metadata.response_code = ResponseCode::NotImp;
            return self.finish(resp, limit, started);
        }
        if req.queries.len() != 1 {
            resp.metadata.response_code = ResponseCode::FormErr;
            return self.finish(resp, limit, started);
        }
        let query = req.queries[0].clone();

        // Só a internet (IN). O cache e o motor não distinguem classe: outra não pode receber a resposta desta.
        if query.query_class() != DNSClass::IN {
            resp.metadata.response_code = ResponseCode::Refused;
            return self.finish(resp, limit, started);
        }

        match query.query_type() {
            // Transferência de zona não faz sentido num recursivo.
            RecordType::AXFR | RecordType::IXFR => {
                resp.metadata.response_code = ResponseCode::Refused;
                return self.finish(resp, limit, started);
            }
            // ANY é muito usado em ataques de amplificação (RFC 8482).
            RecordType::ANY => {
                resp.metadata.response_code = ResponseCode::NotImp;
                return self.finish(resp, limit, started);
            }
            _ => {}
        }

        if regras.blocklist.is_blocked(query.name()) {
            m.blocked.fetch_add(1, Relaxed);
            resp.metadata.response_code = ResponseCode::NXDomain;
            return self.finish(resp, limit, started);
        }

        let answer = self.lookup(query, dnssec_ok).await;
        if answer.rcode == ResponseCode::NoError && answer.answers.is_empty() {
            m.nodata.fetch_add(1, Relaxed);
        }
        resp.metadata.response_code = answer.rcode;
        // AD (dados autênticos): só quando o DNSSEC validou tudo e o cliente pediu (DO ou AD), como o Unbound.
        if (dnssec_ok || req.metadata.authentic_data) && tudo_seguro(&answer.answers, &answer.authority) {
            resp.metadata.authentic_data = true;
        }
        let mut answers = answer.answers;
        if self.respostas.rodizio && answers.len() > 1 {
            girar(&mut answers, self.rodizio.fetch_add(1, Relaxed));
        }
        let positiva = !answers.is_empty();
        resp.answers = answers;
        if !(self.respostas.minimas && positiva) {
            resp.authorities = answer.authority;
        }
        self.finish(resp, limit, started)
    }

    async fn lookup(self: &Arc<Self>, query: Query, dnssec_ok: bool) -> Answer {
        match self.cache.consultar(&query, dnssec_ok) {
            Some(Achado::Valido { resposta, prefetch }) => {
                self.metrics.cache_hits.fetch_add(1, Relaxed);
                if prefetch {
                    // Renova em segundo plano; o cliente já sai com a resposta do cache.
                    self.metrics.prefetches.fetch_add(1, Relaxed);
                    let eu = self.clone();
                    tokio::spawn(async move {
                        eu.resolver_compartilhado(query, dnssec_ok).await;
                    });
                }
                resposta
            }
            Some(Achado::Vencido(vencida)) => {
                self.metrics.cache_misses.fetch_add(1, Relaxed);
                // Tenta a resposta nova; se falhar ou demorar, entrega a vencida.
                // A resolução continua em segundo plano e atualiza o cache.
                let eu = self.clone();
                let q = query.clone();
                let tarefa = tokio::spawn(async move { eu.resolver_compartilhado(q, dnssec_ok).await });
                match tokio::time::timeout(self.respostas.espera_antes_de_vencida, tarefa).await {
                    Ok(Ok(nova)) if nova.rcode != ResponseCode::ServFail => nova,
                    _ => {
                        self.metrics.served_expired.fetch_add(1, Relaxed);
                        vencida
                    }
                }
            }
            None => {
                self.metrics.cache_misses.fetch_add(1, Relaxed);
                self.resolver_compartilhado(query, dnssec_ok).await
            }
        }
    }

    /// Resolve pelo recursor, juntando consultas iguais, e guarda no cache.
    async fn resolver_compartilhado(&self, query: Query, dnssec_ok: bool) -> Answer {
        let key: InflightKey = (
            query.name().to_ascii().to_ascii_lowercase(),
            query.query_type(),
            query.query_class(),
            dnssec_ok,
        );
        let cell = self.inflight.lock().unwrap().entry(key.clone()).or_default().clone();
        let answer = cell
            .get_or_init(|| async {
                self.metrics.inflight.fetch_add(1, Relaxed);
                let t0 = Instant::now();
                let a = match tokio::time::timeout(
                    self.limits.resolve_timeout,
                    self.upstream.resolve(query.clone(), dnssec_ok),
                )
                .await
                {
                    Ok(a) => a,
                    Err(_) => Answer::servfail(),
                };
                self.metrics.observe_recursion(t0.elapsed());
                self.metrics.inflight.fetch_sub(1, Relaxed);
                self.cache.insert(&query, dnssec_ok, &a);
                a
            })
            .await
            .clone();
        let mut map = self.inflight.lock().unwrap();
        if map.get(&key).is_some_and(|c| Arc::ptr_eq(c, &cell)) {
            map.remove(&key);
        }
        drop(map);
        self.metrics.cache_entries.store(self.cache.len() as u64, Relaxed);
        answer
    }

    fn registrar_dnstap(&self, cliente: SocketAddr, local: SocketAddr, t: Transport, resposta: &[u8]) {
        if let Some(d) = &self.dnstap {
            let p = match t {
                Transport::Udp => Protocolo::Udp,
                Transport::Tcp => Protocolo::Tcp,
            };
            d.resposta_ao_cliente(cliente, local, p, resposta);
        }
    }

    fn finish(&self, mut resp: Message, limit: u16, started: Instant) -> Option<Vec<u8>> {
        let m = &self.metrics;
        match resp.metadata.response_code {
            ResponseCode::NoError => m.rcode_noerror.fetch_add(1, Relaxed),
            ResponseCode::NXDomain => m.rcode_nxdomain.fetch_add(1, Relaxed),
            ResponseCode::ServFail => m.rcode_servfail.fetch_add(1, Relaxed),
            ResponseCode::Refused => m.rcode_refused.fetch_add(1, Relaxed),
            _ => m.rcode_other.fetch_add(1, Relaxed),
        };
        let mut bytes = resp.to_vec().ok()?;
        if bytes.len() > limit as usize {
            // Não cabe no UDP: manda vazio com TC=1 para o cliente repetir por TCP.
            m.truncated.fetch_add(1, Relaxed);
            resp.answers.clear();
            resp.authorities.clear();
            resp.additionals.clear();
            resp.metadata.truncation = true;
            bytes = resp.to_vec().ok()?;
        }
        m.observe_latency(started.elapsed());
        Some(bytes)
    }
}

/// Todos os registros da resposta (ou, sem resposta, da autoridade) validados pelo DNSSEC.
fn tudo_seguro(answers: &[hickory_proto::rr::Record], autoridade: &[hickory_proto::rr::Record]) -> bool {
    use hickory_proto::dnssec::Proof;
    let base = if answers.is_empty() { autoridade } else { answers };
    let mut algum = false;
    for r in base.iter().filter(|r| r.record_type() != RecordType::RRSIG) {
        if r.proof != Proof::Secure {
            return false;
        }
        algum = true;
    }
    algum
}

/// Gira a ordem dentro de cada grupo seguido de registros com o mesmo nome e tipo
/// (um CNAME no começo da resposta fica onde está).
fn girar(recs: &mut [hickory_proto::rr::Record], n: usize) {
    let mut i = 0;
    while i < recs.len() {
        let mut j = i + 1;
        while j < recs.len() && recs[j].record_type() == recs[i].record_type() && recs[j].name == recs[i].name {
            j += 1;
        }
        if j - i > 1 {
            let k = n % (j - i);
            recs[i..j].rotate_left(k);
        }
        i = j;
    }
}

pub async fn serve_udp(socket: Arc<UdpSocket>, resolver: Arc<Resolver>) {
    let local = socket.local_addr().unwrap_or_else(|_| SocketAddr::from(([0, 0, 0, 0], 0)));
    let permits = Arc::new(Semaphore::new(resolver.limits.max_inflight_udp));
    let mut buf = vec![0u8; 4096];
    loop {
        let (n, src) = match socket.recv_from(&mut buf).await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(%e, "erro ao receber UDP");
                continue;
            }
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue; // sobrecarga: descarta em vez de acumular
        };
        let data = buf[..n].to_vec();
        let (sock, res) = (socket.clone(), resolver.clone());
        tokio::spawn(async move {
            if let Some(out) = res.handle(src.ip(), &data, Transport::Udp).await {
                if sock.send_to(&out, src).await.is_ok() {
                    res.registrar_dnstap(src, local, Transport::Udp, &out);
                }
            }
            drop(permit);
        });
    }
}

pub async fn serve_tcp(listener: TcpListener, resolver: Arc<Resolver>) {
    let permits = Arc::new(Semaphore::new(resolver.limits.max_tcp_connections));
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(%e, "erro ao aceitar TCP");
                continue;
            }
        };
        let Ok(permit) = permits.clone().try_acquire_owned() else {
            continue; // muitas conexões abertas: fecha esta
        };
        let res = resolver.clone();
        tokio::spawn(async move {
            let _ = tcp_conn(stream, peer, res).await;
            drop(permit);
        });
    }
}

async fn tcp_conn(mut stream: TcpStream, peer: SocketAddr, res: Arc<Resolver>) -> std::io::Result<()> {
    let local = stream.local_addr()?;
    let idle = res.limits.tcp_idle_timeout;
    loop {
        let mut len = [0u8; 2];
        match tokio::time::timeout(idle, stream.read_exact(&mut len)).await {
            Ok(Ok(_)) => {}
            _ => return Ok(()),
        }
        let n = u16::from_be_bytes(len) as usize;
        let mut msg = vec![0u8; n];
        if tokio::time::timeout(idle, stream.read_exact(&mut msg)).await.is_err() {
            return Ok(());
        }
        let Some(out) = res.handle(peer.ip(), &msg, Transport::Tcp).await else {
            return Ok(());
        };
        let mut framed = Vec::with_capacity(out.len() + 2);
        framed.extend_from_slice(&(out.len() as u16).to_be_bytes());
        framed.extend_from_slice(&out);
        stream.write_all(&framed).await?;
        res.registrar_dnstap(peer, local, Transport::Tcp, &out);
    }
}
