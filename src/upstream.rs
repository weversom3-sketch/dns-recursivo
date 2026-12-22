//! Quem resolve de fato: o recursor do Hickory (que parte dos servidores raiz)
//! ou, nos testes, um resolvedor falso.

use async_trait::async_trait;
use hickory_net::runtime::TokioRuntimeProvider;
use hickory_net::{DnsError, NetError};
use hickory_proto::dnssec::Proof;
use hickory_proto::dnssec::rdata::DNSSECRData;
use hickory_proto::op::{Query, ResponseCode};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use hickory_resolver::recursor::{
    DnssecConfig, DnssecPolicy, QNameMinimization, Recursor, RecursorError, RecursorOptions as HickoryOptions,
};
use ipnet::IpNet;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::collections::HashMap;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

/// Resultado de uma resolução, já no formato que o servidor devolve.
#[derive(Debug, Clone)]
pub struct Answer {
    pub rcode: ResponseCode,
    pub answers: Vec<Record>,
    /// Registros de autoridade (o SOA nas respostas negativas).
    pub authority: Vec<Record>,
    /// Por quanto tempo a resposta pode ficar no cache.
    pub ttl: Duration,
}

impl Answer {
    pub fn servfail() -> Self {
        Self { rcode: ResponseCode::ServFail, answers: vec![], authority: vec![], ttl: Duration::ZERO }
    }
}

#[async_trait]
pub trait Upstream: Send + Sync + 'static {
    async fn resolve(&self, query: Query, dnssec_ok: bool) -> Answer;
}

/// Endereços IPv4 e IPv6 dos 13 servidores raiz (root hints da IANA).
pub const ROOT_HINTS: &[&str] = &[
    "198.41.0.4", "170.247.170.2", "192.33.4.12", "199.7.91.13", "192.203.230.10",
    "192.5.5.241", "192.112.36.4", "198.97.190.53", "192.36.148.17", "192.58.128.30",
    "193.0.14.129", "199.7.83.42", "202.12.27.33",
    "2001:503:ba3e::2:30", "2801:1b8:10::b", "2001:500:2::c", "2001:500:2d::d",
    "2001:500:a8::e", "2001:500:2f::f", "2001:500:12::d0d", "2001:500:1::53",
    "2001:7fe::53", "2001:503:c27::2:30", "2001:7fd::1", "2001:500:9f::42", "2001:dc3::35",
];

#[derive(Clone)]
pub struct RecursorOptions {
    pub roots: Vec<IpAddr>,
    pub dnssec_validate: bool,
    pub case_randomization: bool,
    /// Redes que o recursor nunca deve consultar (além das privadas, que já ficam de fora).
    pub deny_servers: Vec<IpNet>,
    pub record_cache_size: usize,
    /// Desiste quando um pedaço do nome responde NXDOMAIN (RFC 8020 estrita).
    pub qname_estrita: bool,
    /// Domínios tratados como sem DNSSEC (domain-insecure do Unbound), em minúsculas.
    pub dominios_inseguros: Vec<Name>,
    /// Máximo de etapas (recursion_limit e ns_recursion_limit da Hickory).
    pub limite_recursao: u8,
}

type HickoryRecursor = Recursor<TokioRuntimeProvider>;

pub struct RecursorUpstream {
    opts: RecursorOptions,
    recursor: RwLock<Arc<HickoryRecursor>>,
    ipv6: AtomicBool,
    /// Zonas que provamos sem DNSSEC (pai assinado prova que não há DS) → até quando vale.
    inseguras: Mutex<HashMap<Name, Instant>>,
    /// Nomes em que a prova não saiu (DNSSEC de verdade ou servidor fora do ar) → até quando não tentar de novo.
    sem_prova: Mutex<HashMap<Name, Instant>>,
}

/// Quanto tempo vale a prova de zona sem DNSSEC, e a falta dela.
const PROVA_VALE: Duration = Duration::from_secs(3600);
const SEM_PROVA_VALE: Duration = Duration::from_secs(60);
/// Teto das duas listas (limpa tudo ao passar: só custa refazer as provas).
const MAX_PROVAS: usize = 5000;

impl RecursorUpstream {
    pub fn new(opts: RecursorOptions) -> Result<Self, String> {
        Self::com_ipv6(opts, true)
    }

    /// Cria o recursor já sabendo se o IPv6 sai para a internet.
    pub fn com_ipv6(opts: RecursorOptions, ipv6: bool) -> Result<Self, String> {
        let recursor = Arc::new(criar_recursor(&opts, ipv6)?);
        Ok(Self {
            opts,
            recursor: RwLock::new(recursor),
            ipv6: AtomicBool::new(ipv6),
            inseguras: Mutex::default(),
            sem_prova: Mutex::default(),
        })
    }

    pub fn is_validating(&self) -> bool {
        self.atual().is_validating()
    }

    pub fn ipv6_em_uso(&self) -> bool {
        self.ipv6.load(Relaxed)
    }

    /// Liga ou desliga o IPv6 na saída. Troca o recursor (o cache dele recomeça;
    /// o cache de respostas do servidor continua).
    pub fn usar_ipv6(&self, ipv6: bool) -> Result<(), String> {
        if self.ipv6.load(Relaxed) == ipv6 {
            return Ok(());
        }
        let novo = Arc::new(criar_recursor(&self.opts, ipv6)?);
        *self.recursor.write().unwrap() = novo;
        self.ipv6.store(ipv6, Relaxed);
        Ok(())
    }

    /// Todos os registros marcados como inválidos estão em domínios declarados sem DNSSEC?
    #[cfg_attr(not(test), allow(dead_code))]
    fn bogus_so_em_inseguros(&self, registros: &[Record]) -> bool {
        let lista = &self.opts.dominios_inseguros;
        !lista.is_empty()
            && registros
                .iter()
                .filter(|r| r.proof == Proof::Bogus)
                .all(|r| lista.iter().any(|d| d.zone_of(&r.name.to_lowercase())))
    }

    /// O nome está numa zona sem DNSSEC? Lista dominios_inseguros ou prova pela cadeia de DS.
    async fn zona_insegura(&self, nome: &Name) -> bool {
        let nome = nome.to_lowercase();
        if self.opts.dominios_inseguros.iter().any(|d| d.zone_of(&nome)) {
            return true;
        }
        let agora = Instant::now();
        if self.inseguras.lock().unwrap().iter().any(|(z, ate)| *ate > agora && z.zone_of(&nome)) {
            return true;
        }
        if self.sem_prova.lock().unwrap().get(&nome).is_some_and(|ate| *ate > agora) {
            return false;
        }
        match self.provar_insegura(&nome).await {
            Err(SemResposta) => false,   // tempo esgotado ou servidor com erro: não prova nada, a próxima pergunta tenta de novo
            Ok(Some(z)) => {
                tracing::debug!(name = %nome, zona = %z, "zona sem DNSSEC provada pela cadeia de DS");
                let mut l = self.inseguras.lock().unwrap();
                if l.len() >= MAX_PROVAS { l.clear(); }
                l.insert(z, agora + PROVA_VALE);
                true
            }
            Ok(None) => {
                let mut l = self.sem_prova.lock().unwrap();
                if l.len() >= MAX_PROVAS { l.clear(); }
                l.insert(nome, agora + SEM_PROVA_VALE);
                false
            }
        }
    }

    /// A biblioteca marca como forjado (bogus) tudo de uma zona cujo começo ela não acha, por exemplo quando os
    /// servidores da zona não respondem o NS do próprio nome (Tencent ovscdns.com, cortahewt.com). O Unbound decide
    /// pela cadeia de DS: zona filha de um pai assinado que prova não haver DS é insegura. Fazemos o mesmo,
    /// descendo do domínio logo abaixo do TLD até o nome: devolve a zona provada sem DNSSEC, se houver.
    async fn provar_insegura(&self, nome: &Name) -> Result<Option<Name>, SemResposta> {
        let n = nome.num_labels();
        for k in 2..=n {
            let z = nome.trim_to(k as usize);
            match self.atual().resolve(Query::query(z.clone(), RecordType::DS), Instant::now(), true).await {
                // DS assinado: a zona tem DNSSEC, a prova continua mais abaixo
                Ok(m) if m.answers.iter().any(|r| r.record_type() == RecordType::DS && r.proof == Proof::Secure) => continue,
                Ok(m) => {
                    tracing::debug!(zona = %z, provas = ?m.answers.iter().map(|r| r.proof).collect::<Vec<_>>(), "sem prova: DS sem validação");
                    return Ok(None);
                }
                Err(RecursorError::Negative(neg)) if neg.is_no_records_found() && !neg.is_nx_domain() => {
                    let prova: Vec<Proof> = neg.authorities.iter().flat_map(|l| l.iter()).filter(|r| matches!(r.record_type(), RecordType::NSEC | RecordType::NSEC3)).map(|r| r.proof).collect();
                    // o próprio pai já é inseguro: tudo abaixo também é
                    if neg.authorities.iter().flat_map(|l| l.iter()).any(|r| r.proof == Proof::Insecure) {
                        return Ok(Some(z));
                    }
                    if prova.is_empty() || prova.iter().any(|p| *p != Proof::Secure) {
                        tracing::debug!(zona = %z, ?prova, "sem prova: a negativa do DS veio sem NSEC/NSEC3 validado");
                        return Ok(None);
                    }
                    // pai assinado prova que não há DS; vale só se z começa uma zona: o pai prova que a delegou, ou ela tem SOA próprio
                    if delegacao_sem_ds(&z, neg.authorities.iter().flat_map(|l| l.iter())) || self.tem_soa(&z).await? {
                        return Ok(Some(z));
                    }
                }
                Err(e) if e.is_nx_domain() || negativa_bogus(&e) => {
                    tracing::debug!(zona = %z, erro = %e, "sem prova: DS inexistente ou forjado");
                    return Ok(None);
                }
                Err(_) => return Err(SemResposta),
            }
        }
        tracing::debug!(%nome, "sem prova: nenhuma delegação sem DS até o nome");
        Ok(None)
    }

    /// O nome é o começo de uma zona (o SOA dele existe, mesmo que marcado como forjado)?
    async fn tem_soa(&self, z: &Name) -> Result<bool, SemResposta> {
        match self.atual().resolve(Query::query(z.clone(), RecordType::SOA), Instant::now(), true).await {
            Ok(m) => Ok(m.answers.iter().any(|r| r.record_type() == RecordType::SOA && r.name.to_lowercase() == *z)),
            Err(e) if e.is_no_records_found() || e.is_nx_domain() || negativa_bogus(&e) => Ok(false),
            Err(_) => Err(SemResposta),
        }
    }

    fn atual(&self) -> Arc<HickoryRecursor> {
        self.recursor.read().unwrap().clone()
    }

    /// Raízes IPv6 da lista em uso (para conferir se o IPv6 sai).
    pub fn raizes_ipv6(&self) -> Vec<IpAddr> {
        self.opts.roots.iter().copied().filter(IpAddr::is_ipv6).collect()
    }
}

fn criar_recursor(opts: &RecursorOptions, ipv6: bool) -> Result<HickoryRecursor, String> {
    let policy = if opts.dnssec_validate {
        // Âncora de confiança embutida (chave da raiz da IANA).
        {
            let mut dnssec = DnssecConfig::default();
            // O padrão da biblioteca é 1.048.576 e não tem relação com o record_cache_size:
            // era o que fazia a memória da TV box só subir.
            dnssec.validation_cache_size = Some(opts.record_cache_size);
            DnssecPolicy::ValidateWithStaticKey(dnssec)
        }
    } else {
        DnssecPolicy::SecurityUnaware
    };
    let mut options = HickoryOptions {
        case_randomization: opts.case_randomization,
        response_cache_size: opts.record_cache_size as u64,
        qname_minimization: if opts.qname_estrita { QNameMinimization::Strict } else { QNameMinimization::Relaxed },
        recursion_limit: opts.limite_recursao,
        ns_recursion_limit: opts.limite_recursao,
        ..HickoryOptions::default()
    };
    options.cache_policy = politica_de_cache();
    // Mantém a lista recomendada (redes privadas etc.) e acrescenta as do provedor.
    options.deny_server.extend(opts.deny_servers.iter().copied());
    let raizes: Vec<IpAddr> = if ipv6 {
        opts.roots.clone()
    } else {
        // Sem IPv6 na saída: nenhum servidor IPv6, nem raiz. Senão cada tentativa
        // por IPv6 espera o tempo esgotar e a resposta vira SERVFAIL.
        options.deny_server.push("::/0".parse().unwrap());
        opts.roots.iter().copied().filter(IpAddr::is_ipv4).collect()
    };
    Recursor::new(&raizes, policy, None, options, TokioRuntimeProvider::new())
        .map_err(|e| format!("erro ao criar o recursor: {e}"))
}

/// Cache interno do recursor: a delegação (NS e a resposta "não há NS aqui" da minimização do nome) fica no
/// mínimo 60 s. Zonas com TTL 0 em tudo (sicoob.com.br: NS, SOA e respostas) faziam a cada pedido o caminho
/// inteiro, com várias perguntas de NS em sequência; uma perdida e a resposta passava de 10 s (SERVFAIL).
/// As respostas em si continuam com o TTL do dono (0 = pergunta de novo, uma só ao servidor da zona).
pub fn politica_de_cache() -> hickory_resolver::TtlConfig {
    toml::from_str("[default]\n[NS]\npositive_min_ttl = 60\nnegative_min_ttl = 60\n").expect("política de cache fixa")
}

/// Confere se o IPv6 sai para a internet: pergunta ". NS" às raízes IPv6.
/// Basta uma responder dentro do prazo.
pub async fn ipv6_sai(raizes: &[IpAddr], prazo: Duration) -> bool {
    use tokio::net::UdpSocket;
    // Consulta fixa: id 0x5256, sem recursão, ". IN NS".
    const PERGUNTA: [u8; 17] = [0x52, 0x56, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 1];
    let Ok(sock) = UdpSocket::bind("[::]:0").await else {
        return false;
    };
    for r in raizes.iter().take(4) {
        let _ = sock.send_to(&PERGUNTA, (*r, 53)).await;
    }
    let mut buf = [0u8; 2048];
    let fim = tokio::time::Instant::now() + prazo;
    loop {
        match tokio::time::timeout_at(fim, sock.recv_from(&mut buf)).await {
            Ok(Ok((n, de))) if n >= 12 && buf[0] == 0x52 && buf[1] == 0x56 && raizes.contains(&de.ip()) => return true,
            Ok(Ok(_)) => continue,
            _ => return false,
        }
    }
}

/// TTL usado em respostas negativas quando não há SOA.
const NEGATIVE_TTL_SEM_SOA: u32 = 30;

/// Algum registro da resposta falhou na validação DNSSEC?
pub fn algum_bogus(registros: &[Record]) -> bool {
    registros.iter().any(|r| r.proof == hickory_proto::dnssec::Proof::Bogus)
}

#[async_trait]
impl Upstream for RecursorUpstream {
    async fn resolve(&self, query: Query, dnssec_ok: bool) -> Answer {
        self.resolver_uma(query, dnssec_ok, 0).await
    }
}

/// Os NSEC/NSEC3 validados do pai provam que z é (ou pode ser, com opt-out) uma delegação sem DS? É o que o Unbound olha (RFC 5155
/// 8.9 e RFC 6840 4.4); não depende de a zona ter SOA próprio (os servidores que recolhem domínios de vírus respondem com o SOA da raiz).
/// Registro do próprio z sem NS = z não é delegação (pode ter zonas assinadas abaixo): não vale.
fn delegacao_sem_ds<'a>(z: &Name, autoridade: impl Iterator<Item = &'a Record>) -> bool {
    let tipos = |t: &hickory_proto::rr::RecordTypeSet| t.contains(RecordType::NS) && !t.contains(RecordType::SOA) && !t.contains(RecordType::DS);
    let z = z.to_lowercase();
    let mut coberto = false;
    for r in autoridade.filter(|r| r.proof == Proof::Secure) {
        match &r.data {
            RData::DNSSEC(DNSSECRData::NSEC(n)) if r.name.to_lowercase() == z => return tipos(n.type_set()),
            RData::DNSSEC(DNSSECRData::NSEC3(n)) => {
                // só o NSEC3 da zona logo acima fala desta delegação
                if r.name.base_name().to_lowercase() != z.base_name() { continue; }
                let (Ok(h), Some(dono), Some(prox)) = (n.hash_algorithm().hash(n.salt(), &z, n.iterations()), r.name.iter().next(), n.next_hashed_owner_name_base32()) else { continue };
                let h = data_encoding::BASE32_DNSSEC.encode(h.as_ref()).into_bytes();
                let (dono, prox) = (dono.to_ascii_lowercase(), prox.as_bytes().to_ascii_lowercase());
                if h == dono { return tipos(n.type_set()); }
                let entre = if dono < prox { dono < h && h < prox } else { h > dono || h < prox };   // o último dá a volta
                coberto |= entre && n.opt_out();
            }
            _ => {}
        }
    }
    coberto
}

/// Negativa marcada como forjada numa zona sem DNSSEC: vale como negativa comum.
/// NXDOMAIN só quando a resposta negativa é do próprio nome pedido; se veio de uma pergunta intermediária
/// (a Tencent responde NXDOMAIN para sched.ovscdns.com, que tem nomes abaixo), é NODATA: o nome pode existir.
fn negativa_insegura(query: &Query, e: RecursorError) -> Answer {
    let RecursorError::Net(NetError::Dns(DnsError::Nsec { response, .. })) = e else {
        return Answer::servfail();
    };
    let qname = query.name().to_lowercase();
    let do_proprio = response.queries.first().is_some_and(|q| q.name().to_lowercase() == qname);
    let rcode = if do_proprio && response.metadata.response_code == ResponseCode::NXDomain { ResponseCode::NXDomain } else { ResponseCode::NoError };
    // o SOA da zona (de um nome acima do pedido), sem marca de forjado
    let soa: Option<Record> = response
        .authorities
        .iter()
        .find(|r| r.record_type() == RecordType::SOA && r.name.to_lowercase().zone_of(&qname))
        .cloned()
        .map(|mut r| { r.proof = Proof::Insecure; r });
    let ttl = soa
        .as_ref()
        .and_then(|r| match &r.data { RData::SOA(s) => Some(r.ttl.min(s.minimum)), _ => None })
        .unwrap_or(NEGATIVE_TTL_SEM_SOA);
    tracing::debug!(name = %query.name(), ?rcode, "negativa em zona sem DNSSEC");
    Answer { rcode, answers: vec![], authority: soa.into_iter().collect(), ttl: Duration::from_secs(ttl as u64) }
}

/// A prova parou no meio porque alguém não respondeu: não dá para dizer nem que sim nem que não.
struct SemResposta;

/// Quantos apelidos (CNAME) seguimos por conta própria, no máximo.
const MAX_CNAME_PROPRIO: u8 = 8;

/// A biblioteca recusou uma resposta negativa por falta de prova DNSSEC?
fn negativa_bogus(e: &RecursorError) -> bool {
    matches!(e, RecursorError::Net(NetError::Dns(DnsError::Nsec { proof: Proof::Bogus, .. })))
}

impl RecursorUpstream {
    fn resolver_uma(
        &self,
        query: Query,
        dnssec_ok: bool,
        profundidade: u8,
    ) -> Pin<Box<dyn Future<Output = Answer> + Send + '_>> {
        Box::pin(async move {
            let r = self.atual().resolve(query.clone(), Instant::now(), dnssec_ok).await;
            // Registro "forjado" numa zona provadamente sem DNSSEC (lista ou cadeia de DS) vale como inseguro.
            let inseguro = match &r {
                Ok(msg) if algum_bogus(&msg.answers) => {
                    let mut nomes: Vec<Name> = msg.answers.iter().filter(|r| r.proof == Proof::Bogus).map(|r| r.name.to_lowercase()).collect();
                    nomes.dedup();
                    let mut todos = true;
                    for n in &nomes {
                        if !self.zona_insegura(n).await { todos = false; break; }
                    }
                    todos
                }
                Err(e) if negativa_bogus(e) => self.zona_insegura(query.name()).await,
                _ => false,
            };
            match r {
                Ok(msg) if algum_bogus(&msg.answers) && !inseguro => {
                    // Como o Unbound: assinatura DNSSEC quebrada vira SERVFAIL, nunca resposta.
                    let invalidos: Vec<String> = msg
                        .answers
                        .iter()
                        .filter(|r| r.proof == Proof::Bogus)
                        .map(|r| format!("{} {}", r.name, r.record_type()))
                        .collect();
                    tracing::debug!(name = %query.name(), ?invalidos, "DNSSEC inválido (bogus), respondendo SERVFAIL");
                    Answer::servfail()
                }
                Ok(mut msg) => {
                    // Domínio declarado sem DNSSEC: a marca de inválido não vale, vira inseguro.
                    for r in msg.answers.iter_mut().filter(|r| r.proof == Proof::Bogus) {
                        r.proof = Proof::Insecure;
                    }
                    let rcode = msg.metadata.response_code;
                    let ttl = msg.answers.iter().map(|r| r.ttl).min().unwrap_or(NEGATIVE_TTL_SEM_SOA);
                    Answer {
                        rcode,
                        answers: msg.answers,
                        // Na autoridade, registro inválido só sai da resposta (o Unbound também limpa).
                        authority: msg
                            .authorities
                            .into_iter()
                            .filter(|r| r.proof != hickory_proto::dnssec::Proof::Bogus)
                            .collect(),
                        ttl: Duration::from_secs(ttl as u64),
                    }
                }
                Err(e) if e.is_nx_domain() || e.is_no_records_found() => {
                    let rcode = if e.is_nx_domain() { ResponseCode::NXDomain } else { ResponseCode::NoError };
                    let soa = e.into_soa();
                    let ttl = soa
                        .as_ref()
                        // RFC 2308: o TTL negativo é o menor entre o TTL do SOA e o campo minimum.
                        .map(|s| s.ttl.min(s.data.minimum))
                        .unwrap_or(NEGATIVE_TTL_SEM_SOA);
                    let authority = soa.map(|s| vec![s.into_record_of_rdata()]).unwrap_or_default();
                    Answer { rcode, answers: vec![], authority, ttl: Duration::from_secs(ttl as u64) }
                }
                Err(e) if inseguro => negativa_insegura(&query, e),
                Err(e)
                    if negativa_bogus(&e)
                        && query.query_type() != RecordType::CNAME
                        && profundidade < MAX_CNAME_PROPRIO =>
                {
                    // A biblioteca erra quando o nome é um apelido (CNAME) numa zona assinada e o
                    // destino, em outra zona, não tem o tipo pedido (ex.: www.taboola.com AAAA):
                    // ela procura a prova NSEC na zona do apelido e marca tudo como forjado.
                    // O Unbound valida cada parte na sua zona; fazemos o mesmo: o apelido validado
                    // aqui e o destino validado na consulta seguinte. Negativa forjada de verdade
                    // continua SERVFAIL, porque o destino também passa pela validação.
                    self.seguir_cname(query, dnssec_ok, profundidade).await
                }
                Err(e) => {
                    tracing::debug!(%e, name = %query.name(), "falha na resolução");
                    Answer::servfail()
                }
            }
        })
    }

    async fn seguir_cname(&self, query: Query, dnssec_ok: bool, profundidade: u8) -> Answer {
        let mut q = query.clone();
        q.set_query_type(RecordType::CNAME);
        let Ok(msg) = self.atual().resolve(q, Instant::now(), dnssec_ok).await else {
            return Answer::servfail();
        };
        if algum_bogus(&msg.answers) {
            return Answer::servfail();
        }
        let cnames: Vec<Record> = msg
            .answers
            .into_iter()
            .filter(|r| {
                r.name == *query.name()
                    && (r.record_type() == RecordType::CNAME || r.record_type() == RecordType::RRSIG)
            })
            .collect();
        let Some(destino) = cnames.iter().find_map(|r| match &r.data {
            RData::CNAME(c) => Some(c.0.clone()),
            _ => None,
        }) else {
            // Não é apelido: a negativa forjada vale.
            tracing::debug!(name = %query.name(), "negativa DNSSEC inválida (bogus), respondendo SERVFAIL");
            return Answer::servfail();
        };
        let mut qd = query.clone();
        qd.set_name(destino);
        let fim = self.resolver_uma(qd, dnssec_ok, profundidade + 1).await;
        if fim.rcode == ResponseCode::ServFail {
            return fim;
        }
        let ttl_cname = cnames.iter().map(|r| r.ttl).min().unwrap_or(0);
        // A resposta só sai marcada como validada (bit AD) se o destino também foi validado.
        let base = if fim.answers.is_empty() { &fim.authority } else { &fim.answers };
        let destino_seguro = !base.is_empty() && base.iter().all(|r| r.proof == Proof::Secure);
        let mut answers = cnames;
        if !destino_seguro {
            for r in &mut answers {
                if r.proof == Proof::Secure {
                    r.proof = Proof::Insecure;
                }
            }
        }
        answers.extend(fim.answers);
        Answer {
            rcode: fim.rcode,
            answers,
            authority: fim.authority,
            ttl: fim.ttl.min(Duration::from_secs(ttl_cname as u64)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::dnssec::Proof;
    use hickory_proto::rr::{Name, RData, rdata::A};

    fn registro(proof: Proof) -> Record {
        let mut r = Record::from_rdata(Name::from_ascii("exemplo.test.").unwrap(), 300, RData::A(A::new(192, 0, 2, 1)));
        r.proof = proof;
        r
    }

    fn upstream_com_inseguros(lista: &[&str]) -> RecursorUpstream {
        let opts = RecursorOptions {
            roots: vec!["198.41.0.4".parse().unwrap()],
            dnssec_validate: true,
            case_randomization: false,
            deny_servers: vec![],
            record_cache_size: 100,
            qname_estrita: false,
            limite_recursao: 64,
            dominios_inseguros: lista.iter().map(|d| Name::from_ascii(d).unwrap().to_lowercase()).collect(),
        };
        RecursorUpstream::com_ipv6(opts, false).unwrap()
    }

    fn bogus_em(nome: &str) -> Record {
        let mut r = Record::from_rdata(Name::from_ascii(nome).unwrap(), 300, RData::A(A::new(192, 0, 2, 1)));
        r.proof = Proof::Bogus;
        r
    }

    #[tokio::test]
    async fn bogus_so_vale_dentro_dos_dominios_inseguros() {
        let u = upstream_com_inseguros(&["ovscdns.com"]);
        assert!(u.bogus_so_em_inseguros(&[bogus_em("1306379396.ovslegodl.sched.OVSCDNS.com.")]));
        assert!(u.bogus_so_em_inseguros(&[bogus_em("ovscdns.com."), registro(Proof::Secure)]));
        // Um inválido fora da lista derruba a resposta inteira.
        assert!(!u.bogus_so_em_inseguros(&[bogus_em("a.ovscdns.com."), bogus_em("exemplo.test.")]));
        // Parecido no fim não é subdomínio.
        assert!(!u.bogus_so_em_inseguros(&[bogus_em("xovscdns.com.")]));
        assert!(!upstream_com_inseguros(&[]).bogus_so_em_inseguros(&[bogus_em("a.ovscdns.com.")]));
    }

    #[tokio::test]
    async fn sem_ipv6_o_recursor_e_trocado() {
        let u = upstream_com_inseguros(&[]);
        assert!(!u.ipv6_em_uso());
        u.usar_ipv6(true).unwrap();
        assert!(u.ipv6_em_uso());
        u.usar_ipv6(false).unwrap();
        assert!(!u.ipv6_em_uso());
    }

    /// vendor/hickory-proto: a ordem dos registros assinados é a dos nomes já em minúsculas (RFC 4034 6.3). lacnic.net mistura maiúsculas.
    #[test]
    fn assinatura_nao_depende_de_maiusculas_no_conteudo() {
        use hickory_proto::dnssec::{Algorithm, TBS, rdata::sig::SigInput};
        use hickory_proto::rr::{DNSClass, SerialNumber, rdata::NS};
        let zona = Name::from_ascii("lacnic.net.").unwrap();
        let conjunto = |l: &[&str]| l.iter().map(|x| Record::from_rdata(zona.clone(), 7200, RData::NS(NS(Name::from_ascii(x).unwrap())))).collect::<Vec<_>>();
        let e = SigInput { type_covered: RecordType::NS, algorithm: Algorithm::ECDSAP256SHA256, num_labels: 2, original_ttl: 7200, sig_expiration: SerialNumber::new(2), sig_inception: SerialNumber::new(1), key_tag: 51375, signer_name: zona.clone() };
        let tbs = |l: Vec<Record>| TBS::from_input(&zona, DNSClass::IN, &e, l.iter()).unwrap().as_ref().to_vec();
        let certo = tbs(conjunto(&["ns.lacnic.net.", "ns2.lacnic.net.", "ns4.apnic.net.", "a.lactld.org."]));
        assert_eq!(certo, tbs(conjunto(&["ns4.apnic.net.", "NS2.LACNIC.NET.", "a.lactld.org.", "NS.lacnic.net."])));
        assert_ne!(certo, tbs(conjunto(&["ns.lacnic.net.", "ns2.lacnic.net.", "ns4.apnic.net."])));
    }
    #[test]
    fn delegacao_sem_ds_so_com_a_prova_do_pai() {
        use hickory_proto::dnssec::{Nsec3HashAlgorithm::SHA1, rdata::{NSEC, NSEC3}};
        let z = Name::from_ascii("exemplo.com.").unwrap();
        let h = SHA1.hash(&[], &z, 0).unwrap().as_ref().to_vec();
        let perto = |d: i16| { let mut x = h.clone(); let u = x.len() - 1; let v = i32::from(u16::from_be_bytes([x[u - 1], x[u]])) + i32::from(d); x[u - 1..].copy_from_slice(&(v.clamp(0, 65535) as u16).to_be_bytes()); x };
        let n3 = |dono: &[u8], prox: Vec<u8>, optout: bool, tipos: &[RecordType], pai: &str, proof: Proof| {
            let nome = Name::from_ascii(format!("{}.{pai}", data_encoding::BASE32_DNSSEC.encode(dono))).unwrap();
            let mut r = Record::from_rdata(nome, 900, RData::DNSSEC(DNSSECRData::NSEC3(NSEC3::new(SHA1, optout, 0, vec![], prox, tipos.iter().copied()))));
            r.proof = proof;
            r
        };
        let ok = |l: Vec<Record>| delegacao_sem_ds(&z, l.iter());
        use RecordType::{A, DS, NS, SOA};
        assert!(ok(vec![n3(&h, perto(9), true, &[NS], "com.", Proof::Secure)]), "o próprio nome, delegado sem DS");
        assert!(ok(vec![n3(&perto(-9), perto(9), true, &[NS, DS], "com.", Proof::Secure)]), "coberto com opt-out");
        assert!(!ok(vec![n3(&perto(-9), perto(9), false, &[NS], "com.", Proof::Secure)]), "coberto sem opt-out: o nome não existe");
        assert!(!ok(vec![n3(&h, perto(9), true, &[A], "com.", Proof::Secure)]), "existe e não é delegação");
        assert!(!ok(vec![n3(&h, perto(9), true, &[], "com.", Proof::Secure), n3(&perto(-9), perto(9), true, &[NS], "com.", Proof::Secure)]), "nome vazio com zonas abaixo");
        assert!(!ok(vec![n3(&h, perto(9), true, &[NS, SOA], "com.", Proof::Secure)]) && !ok(vec![n3(&h, perto(9), true, &[NS, DS], "com.", Proof::Secure)]));
        assert!(!ok(vec![n3(&h, perto(9), true, &[NS], "com.", Proof::Bogus)]), "sem validar não vale");
        assert!(!ok(vec![n3(&h, perto(9), true, &[NS], "org.", Proof::Secure)]) && !ok(vec![n3(&perto(9), perto(90), true, &[NS], "com.", Proof::Secure)]), "de outra zona, ou de outro intervalo");
        assert!(ok(vec![n3(&perto(-9), vec![0; 20], true, &[NS], "com.", Proof::Secure)]), "o último intervalo dá a volta");
        let mut n = Record::from_rdata(z.clone(), 900, RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(Name::from_ascii("f.com.").unwrap(), [NS]))));
        assert!(!ok(vec![n.clone()]));
        n.proof = Proof::Secure;
        assert!(ok(vec![n]));
    }
    #[test]
    fn delegacao_fica_no_minimo_60_s_e_respostas_nao() {
        let p = politica_de_cache();
        assert_eq!(*p.positive_response_ttl_bounds(RecordType::NS).start(), Duration::from_secs(60));
        assert_eq!(*p.negative_response_ttl_bounds(RecordType::NS).start(), Duration::from_secs(60));
        assert_eq!(*p.positive_response_ttl_bounds(RecordType::A).start(), Duration::ZERO);
        assert_eq!(*p.negative_response_ttl_bounds(RecordType::AAAA).start(), Duration::ZERO);
    }

    #[test]
    fn resposta_com_registro_bogus_e_detectada() {
        assert!(!algum_bogus(&[registro(Proof::Secure), registro(Proof::Insecure)]));
        assert!(!algum_bogus(&[registro(Proof::Indeterminate)]));
        assert!(algum_bogus(&[registro(Proof::Secure), registro(Proof::Bogus)]));
        assert!(!algum_bogus(&[]));
    }
}
