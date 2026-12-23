//! Motor próprio: parte dos servidores raiz, desce de delegação em delegação e valida o DNSSEC pela cadeia de DS, como o Unbound.
//! Da biblioteca hickory-proto vêm só o formato das mensagens e a criptografia.
//!
//! Ideias que o deixam simples:
//! - Uma zona é conhecida pela delegação que o PAI deu (nomes e endereços), nunca pelo NS que ela diz de si.
//! - Primeiro busca o dado cru; depois valida. O cru fica guardado com o resultado da validação ao lado.
//! - Sem assinatura só é aceito onde a cadeia de DS prova que não há; a prova não depende do que a zona filha responde.
mod prova;
mod rede;
use crate::compacto::{chave, Chave, Compacto};
use crate::upstream::{Answer, Upstream};
use async_trait::async_trait;
use futures_util::{stream::FuturesUnordered, StreamExt};
use hickory_proto::dnssec::rdata::{DNSKEY, DNSSECRData, DS};
use hickory_proto::dnssec::{Proof, TrustAnchors};
use hickory_proto::op::{Message, Query, ResponseCode};
use hickory_proto::rr::{rdata, DNSClass, Name, RData, Record, RecordType};
use ipnet::IpNet;
use lru::LruCache;
use prova::{conferir, Corte, Negativa, Provas};
use rede::Rede;
use std::collections::HashMap;
use std::future::Future;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Perguntas à internet por pedido de cliente. Cadeias longas de verdade (Samsung) passam de 60.
const MAX_PERGUNTAS: u32 = 160;
const MAX_FUNDO: u8 = 7;
const MAX_APELIDOS: usize = 12;
const MAX_DESCIDAS: usize = 24;
const PRAZO: Duration = Duration::from_millis(1800);
/// Para os tipos que há servidor que ignora: desiste logo, e o endereço comum diz se o nome é um apelido.
const PRAZO_TIPO_NOVO: Duration = Duration::from_millis(1000);
const DELEGACAO_MIN: u64 = 60;
const DIA: u64 = 86_400;
const HORA: u64 = 3600;
/// Tentativas quando a assinatura não confere, cada uma com outros servidores (o Unbound faz até 5).
const MAX_CONFERIR: usize = 4;
/// Forjado de verdade: não refaz tudo a cada pergunta (val-bogus-ttl do Unbound).
const FORJADO_VALE: Duration = Duration::from_secs(60);
/// Quanto vale o "não consegui": evita martelar uma zona fora do ar.
const FALHA_VALE: Duration = Duration::from_secs(3);
const SEM_SOA_S: u32 = 30;

/// Redes onde nenhum servidor de nomes público mora (a resposta apontaria para dentro da rede do provedor).
const PROIBIDAS: &[&str] = &["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24", "192.0.2.0/24", "192.168.0.0/16", "198.18.0.0/15",
    "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3", "::/8", "100::/64", "2001:db8::/32", "fc00::/7", "fe80::/10", "ff00::/8"];

#[derive(Clone)]
pub struct Opcoes { pub raizes: Vec<IpAddr>, pub dnssec: bool, pub embaralhar: bool, pub proibidas: Vec<IpNet>, pub inseguros: Vec<Name>, pub cache: usize, pub porta: u16, pub ancoras: TrustAnchors, pub so_publicos: bool }
impl Opcoes {
    pub fn novas(raizes: Vec<IpAddr>) -> Self { Self { raizes, dnssec: true, embaralhar: false, proibidas: vec![], inseguros: vec![], cache: 50_000, porta: 53, ancoras: TrustAnchors::default(), so_publicos: true } }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Erro { SemResposta, Forjado(String), Limite }
type R<T> = Result<T, Erro>;
type Fut<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone)]
struct Zona { nome: Name, ns: Vec<Name>, cola: HashMap<Name, Vec<IpAddr>>, ate: Instant }

#[derive(Debug, Clone)]
enum Dado {
    /// um conjunto (nome, tipo) e as assinaturas dele; `apelido` = é CNAME ou DNAME em vez do tipo pedido
    Tem { regs: Vec<Record>, sigs: Vec<Record>, apelido: bool },
    Nao { inexistente: bool, soa: Option<Record> },
}
/// O que um servidor da zona respondeu, ainda sem validar. `provas`: NSEC, NSEC3 e as assinaturas da autoridade.
#[derive(Debug, Clone)]
struct Cru { dado: Dado, provas: Vec<Record>, desde: Instant, ate: Instant }

/// O mesmo, do jeito que fica guardado.
struct CruGuardado { dados: Compacto, regs: u16, forma: Forma, desde: Instant, ate: Instant }
#[derive(Clone, Copy)]
enum Forma { Tem { apelido: bool }, Nao { inexistente: bool, soa: bool } }
impl CruGuardado {
    fn fechar(c: &Cru) -> Option<Self> {
        let (dados, regs, forma) = match &c.dado {
            Dado::Tem { regs, sigs, apelido } => (Compacto::fechar([&[&regs[..], &sigs[..]].concat(), &c.provas, &[]])?, regs.len(), Forma::Tem { apelido: *apelido }),
            Dado::Nao { inexistente, soa } => (Compacto::fechar([soa.as_slice(), &c.provas, &[]])?, 0, Forma::Nao { inexistente: *inexistente, soa: soa.is_some() }),
        };
        Some(Self { dados, regs: regs as u16, forma, desde: c.desde, ate: c.ate })
    }
    fn abrir(&self) -> Option<Cru> {
        let [mut r, provas, _] = self.dados.abrir()?;
        let dado = match self.forma {
            Forma::Tem { apelido } => { let sigs = r.split_off(self.regs as usize); Dado::Tem { regs: r, sigs, apelido } }
            Forma::Nao { inexistente, soa } => Dado::Nao { inexistente, soa: if soa { r.pop() } else { None } },
        };
        Some(Cru { dado, provas, desde: self.desde, ate: self.ate })
    }
}
struct ZonaGuardada { dados: Compacto, ate: Instant }
impl ZonaGuardada {
    fn fechar(z: &Zona) -> Option<Self> {
        let ns: Vec<Record> = z.ns.iter().map(|n| Record::from_rdata(z.nome.clone(), 0, RData::NS(rdata::NS(n.clone())))).collect();
        let cola: Vec<Record> = z.cola.iter().flat_map(|(n, l)| l.iter().map(|ip| Record::from_rdata(n.clone(), 0, match ip { IpAddr::V4(i) => RData::A(rdata::A(*i)), IpAddr::V6(i) => RData::AAAA(rdata::AAAA(*i)) }))).collect();
        Some(Self { dados: Compacto::fechar([&ns, &[], &cola])?, ate: z.ate })
    }
    fn abrir(&self, nome: Name) -> Option<Zona> {
        let [ns, _, cola] = self.dados.abrir()?;
        let mut z = Zona { nome, ns: ns.iter().filter_map(|r| match &r.data { RData::NS(n) => Some(n.0.clone()), _ => None }).collect(), cola: HashMap::new(), ate: self.ate };
        for r in &cola { if let Some(ip) = ip_de(r) { z.cola.entry(r.name.clone()).or_default().push(ip); } }
        Some(z)
    }
}

#[derive(Clone)]
enum Estado { Segura(Arc<Vec<DNSKEY>>), Insegura, SemCorte }
/// Zona assinada mais funda acima do nome, ou None se dali para baixo não há assinatura.
type Cadeia = Option<(Name, Arc<Vec<DNSKEY>>)>;

enum Classe { Resposta(Vec<(Name, RecordType, Cru)>), Delegacao(Zona, Vec<(Name, RecordType, Cru)>), Negativa(Cru),
    /// "não há", mas sem SOA e sem se dizer dono da zona
    Duvidosa(Cru), NaoServe }

/// Um pedido de cliente: o que já gastou, e o caminho até aqui (para não andar em círculos).
#[derive(Clone)]
struct Pedido { perguntas: Arc<AtomicU32>, contas: Arc<AtomicU32>, caminho: Vec<(Name, RecordType)>,
    /// a resposta deste nome vai para o cache do servidor: não precisa ficar guardada aqui também
    so_passa: bool,
    /// nova tentativa, depois de uma assinatura que não conferiu
    outra: bool,
    /// quem respondeu nesta tentativa, e quem respondeu numa que não conferiu: destes só se não houver outro
    responderam: Arc<Mutex<Vec<IpAddr>>>, evitar: Arc<Mutex<Vec<IpAddr>>> }
impl Pedido {
    fn novo() -> Self { Self { perguntas: Arc::default(), contas: Arc::default(), caminho: vec![], so_passa: false, outra: false, responderam: Arc::default(), evitar: Arc::default() } }
    fn descer(&self, n: &Name, t: RecordType) -> R<Self> {
        let c = (n.clone(), t);
        if self.caminho.len() >= MAX_FUNDO as usize || self.caminho.contains(&c) { return Err(Erro::Limite); }
        let mut p = self.clone(); p.caminho.push(c); Ok(p)
    }
}

pub struct Motor {
    op: Opcoes, rede: Rede, ipv6: AtomicBool, proibidas: Vec<IpNet>,
    zonas: Mutex<LruCache<Chave, ZonaGuardada>>,
    crus: Mutex<LruCache<Chave, CruGuardado>>,
    estados: Mutex<LruCache<Chave, (Estado, Instant)>>,
    falhas: Mutex<LruCache<Chave, (Erro, Instant)>>,
}

fn chave_zona(n: &Name) -> Chave { chave(n, RecordType::NS, 1) }
/// Tipos que todo servidor conhece.
fn basico(t: RecordType) -> bool { matches!(t, RecordType::A | RecordType::AAAA | RecordType::NS | RecordType::SOA | RecordType::CNAME | RecordType::DS | RecordType::DNSKEY | RecordType::MX | RecordType::TXT | RecordType::PTR) }
fn agora_unix() -> u32 { SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() as u32) }
fn limitar(ttl: u32, min: u64, max: u64) -> Duration { Duration::from_secs((ttl as u64).clamp(min, max)) }
fn ip_de(r: &Record) -> Option<IpAddr> { match &r.data { RData::A(a) => Some(a.0.into()), RData::AAAA(a) => Some(a.0.into()), _ => None } }
fn e_prova(t: RecordType) -> bool { matches!(t, RecordType::NSEC | RecordType::NSEC3) }
fn cobre(r: &Record) -> Option<RecordType> { prova::assinatura(r).map(|s| s.input().type_covered) }

/// Junta os registros da seção por (nome, tipo), só os da zona, cada um com as assinaturas dele.
fn conjuntos(secao: &[Record], zona: &Name) -> Vec<(Name, RecordType, Vec<Record>, Vec<Record>)> {
    let mut l: Vec<(Name, RecordType, Vec<Record>, Vec<Record>)> = vec![];
    for r in secao.iter().filter(|r| r.dns_class == DNSClass::IN && r.record_type() != RecordType::RRSIG && zona.zone_of(&r.name)) {
        let n = r.name.to_lowercase();
        match l.iter_mut().find(|x| x.0 == n && x.1 == r.record_type()) { Some(x) => if !x.2.contains(r) { x.2.push(r.clone()) }, None => l.push((n, r.record_type(), vec![r.clone()], vec![])) }
    }
    for s in secao { if let Some(t) = cobre(s) { let n = s.name.to_lowercase(); if let Some(x) = l.iter_mut().find(|x| x.0 == n && x.1 == t) { x.3.push(s.clone()); } } }
    l
}
/// TTL igual em todo o conjunto: o menor.
fn menor_ttl(regs: &[Record]) -> u32 { regs.iter().map(|r| r.ttl).min().unwrap_or(0) }

/// Entende a resposta de um servidor da `zona` à pergunta (nome, tipo). Só vale o que está dentro da zona.
fn classificar(m: &Message, zona: &Name, nome: &Name, tipo: RecordType) -> Classe {
    let agora = Instant::now();
    let rcode = m.metadata.response_code;
    let nada = |inexistente| Classe::Duvidosa(Cru { dado: Dado::Nao { inexistente, soa: None }, provas: vec![], desde: agora, ate: agora + limitar(SEM_SOA_S, 1, DIA) });
    // servidor antigo que não conhece o tipo (HTTPS em share-dns.net): para o cliente é o mesmo que não haver. Os tipos básicos todos conhecem
    if rcode == ResponseCode::NotImp && !basico(tipo) { return nada(false); }
    if rcode != ResponseCode::NoError && rcode != ResponseCode::NXDomain { return Classe::NaoServe; }
    let provas: Vec<Record> = m.authorities.iter().filter(|r| zona.zone_of(&r.name) && (e_prova(r.record_type()) || cobre(r).is_some_and(|t| e_prova(t) || t == RecordType::SOA))).cloned().collect();
    let resp = conjuntos(&m.answers, zona);
    let serve = |x: &(Name, RecordType, Vec<Record>, Vec<Record>)| (x.0 == *nome && (x.1 == tipo || (x.1 == RecordType::CNAME && !matches!(tipo, RecordType::DS | RecordType::DNSKEY)))) || (x.1 == RecordType::DNAME && x.0 != *nome && x.0.zone_of(nome));
    if resp.iter().any(serve) {
        let l = resp.into_iter().map(|(n, t, regs, sigs)| {
            let ttl = menor_ttl(&regs);
            let apelido = matches!(t, RecordType::CNAME | RecordType::DNAME) && !(n == *nome && t == tipo);
            (n, t, Cru { dado: Dado::Tem { regs, sigs, apelido }, provas: provas.clone(), desde: agora, ate: agora + limitar(ttl, 1, DIA) })
        }).collect();
        return Classe::Resposta(l);
    }
    // só outro tipo do mesmo nome (oast.fun manda o A a quem pede AAAA): o nome existe e o tipo não
    if m.metadata.authoritative && !resp.is_empty() && resp.iter().all(|x| x.0 == *nome) && tipo != RecordType::DS && tipo != RecordType::DNSKEY { return nada(false); }
    if !m.answers.is_empty() && !resp.is_empty() { return Classe::NaoServe; }
    let aut = conjuntos(&m.authorities, zona);
    // delegação: NS de um nome abaixo desta zona, no caminho do que procuramos
    if rcode == ResponseCode::NoError {
        let abaixo = |n: &Name| n != zona && n.zone_of(nome) && !(tipo == RecordType::DS && n == nome);
        if let Some((filha, _, regs, _)) = aut.iter().find(|x| x.1 == RecordType::NS && abaixo(&x.0)) {
            if !aut.iter().any(|x| x.1 == RecordType::SOA) {
                let mut ns: Vec<Name> = regs.iter().filter_map(|r| match &r.data { RData::NS(n) => Some(n.0.to_lowercase()), _ => None }).collect();
                ns.dedup();
                let mut cola: HashMap<Name, Vec<IpAddr>> = HashMap::new();
                // o pai só pode dar endereço de nomes que estão debaixo dele
                for r in m.additionals.iter().filter(|r| zona.zone_of(&r.name)) { let n = r.name.to_lowercase(); if let (Some(ip), true) = (ip_de(r), ns.contains(&n)) { cola.entry(n).or_default().push(ip); } }
                let ttl = menor_ttl(regs);
                let mut junto = vec![];
                // o DS (ou a prova de que não há) já vem com a delegação
                let ds = aut.iter().find(|x| x.1 == RecordType::DS && x.0 == *filha);
                let dado = match ds {
                    Some((_, _, r, s)) => Some((Dado::Tem { regs: r.clone(), sigs: s.clone(), apelido: false }, menor_ttl(r))),
                    None if provas.iter().any(|r| e_prova(r.record_type())) => Some((Dado::Nao { inexistente: false, soa: None }, menor_ttl(&provas))),
                    None => None,
                };
                if let Some((dado, t)) = dado { junto.push((filha.clone(), RecordType::DS, Cru { dado, provas: provas.clone(), desde: agora, ate: agora + limitar(t, 1, DIA) })); }
                return Classe::Delegacao(Zona { nome: filha.clone(), ns, cola, ate: agora + limitar(ttl, DELEGACAO_MIN, DIA) }, junto);
            }
        }
    }
    let soa = aut.iter().find(|x| x.1 == RecordType::SOA && x.0.zone_of(nome)).map(|x| x.2[0].clone());
    // o DS mora no pai: "não há" dito pela própria zona filha não serve
    if tipo == RecordType::DS && soa.as_ref().is_some_and(|s| s.name.to_lowercase() == *nome) && !nome.is_root() { return Classe::NaoServe; }
    if soa.is_none() && !m.metadata.authoritative {
        // com algo na autoridade é um servidor que não cuida da zona e aponta para outro lugar
        if !m.authorities.is_empty() || !m.answers.is_empty() || tipo == RecordType::DS { return Classe::NaoServe; }
        return nada(rcode == ResponseCode::NXDomain);
    }
    let ttl = soa.as_ref().map_or(SEM_SOA_S, |r| match &r.data { RData::SOA(s) => r.ttl.min(s.minimum), _ => SEM_SOA_S });
    Classe::Negativa(Cru { dado: Dado::Nao { inexistente: rcode == ResponseCode::NXDomain, soa }, provas, desde: agora, ate: agora + limitar(ttl, 1, HORA * 3) })
}

impl Motor {
    pub fn novo(op: Opcoes, ipv6: bool) -> Self {
        let lru = |n: usize| NonZeroUsize::new(n.max(100)).unwrap();
        let mut proibidas: Vec<IpNet> = if op.so_publicos { PROIBIDAS.iter().map(|s| s.parse().unwrap()).collect() } else { vec![] };
        proibidas.extend(op.proibidas.iter().copied());
        Self { rede: Rede::nova(op.porta, op.embaralhar), ipv6: AtomicBool::new(ipv6), proibidas,
            zonas: Mutex::new(LruCache::new(lru(op.cache / 2))), crus: Mutex::new(LruCache::new(lru(op.cache))), estados: Mutex::new(LruCache::new(lru(op.cache / 2))), falhas: Mutex::new(LruCache::new(lru(5000))), op }
    }
    pub fn usar_ipv6(&self, sim: bool) { self.ipv6.store(sim, Relaxed); }
    pub fn ipv6_em_uso(&self) -> bool { self.ipv6.load(Relaxed) }
    fn pode(&self, ip: &IpAddr) -> bool { (ip.is_ipv4() || self.ipv6_em_uso()) && !self.proibidas.iter().any(|r| r.contains(ip)) }

    // ---------- buscar ----------
    fn raiz(&self) -> Arc<Zona> {
        let r = Name::root();
        Arc::new(Zona { nome: r.clone(), ns: vec![r.clone()], cola: HashMap::from([(r, self.op.raizes.clone())]), ate: Instant::now() + Duration::from_secs(DIA) })
    }
    /// A delegação guardada mais funda que contém o nome.
    fn zona_de(&self, nome: &Name) -> Arc<Zona> {
        let (mut l, agora) = (self.zonas.lock().unwrap(), Instant::now());
        for k in (1..=nome.num_labels()).rev() {
            let n = nome.trim_to(k as usize);
            let c = chave_zona(&n);
            match l.get(&c) { Some(z) if z.ate > agora => if let Some(z) = z.abrir(n) { return Arc::new(z); }, Some(_) => { l.pop(&c); } None => {} }
        }
        self.raiz()
    }
    fn cru_guardado(&self, nome: &Name, tipo: RecordType) -> Option<Arc<Cru>> {
        let mut l = self.crus.lock().unwrap(); let k = chave(nome, tipo, 0);
        match l.get(&k) { Some(c) if c.ate > Instant::now() => c.abrir().map(Arc::new), Some(_) => { l.pop(&k); None } None => None }
    }
    fn guardar(&self, nome: &Name, tipo: RecordType, c: Cru) -> Arc<Cru> {
        if let Some(g) = CruGuardado::fechar(&c) { self.crus.lock().unwrap().put(chave(nome, tipo, 0), g); }
        Arc::new(c)
    }
    /// Tira o que venceu, começando pelo menos usado.
    pub fn faxina(&self) -> usize {
        const POR_VEZ: usize = 20_000;
        fn limpar<V>(l: &Mutex<LruCache<Chave, V>>, venceu: impl Fn(&V) -> bool) -> usize {
            let mut l = l.lock().unwrap();
            let mortas: Vec<Chave> = l.iter().rev().take(POR_VEZ).filter(|(_, v)| venceu(v)).map(|(k, _)| k.clone()).collect();
            for k in &mortas { l.pop(k); }
            mortas.len()
        }
        let a = Instant::now();
        limpar(&self.crus, |c| c.ate <= a) + limpar(&self.zonas, |z| z.ate <= a) + limpar(&self.estados, |e| e.1 <= a) + limpar(&self.falhas, |f| f.1 <= a)
    }
    pub fn guardados(&self) -> [usize; 3] { [self.crus.lock().unwrap().len(), self.zonas.lock().unwrap().len(), self.estados.lock().unwrap().len()] }

    /// O dado cru de (nome, tipo): do que está guardado ou descendo pelas delegações.
    fn buscar<'a>(&'a self, nome: &'a Name, tipo: RecordType, p: &'a Pedido) -> Fut<'a, R<Arc<Cru>>> {
        Box::pin(async move {
            if let Some(c) = self.cru_guardado(nome, tipo) { return Ok(c); }
            if !matches!(tipo, RecordType::CNAME | RecordType::DS | RecordType::DNSKEY) {
                if let Some(c) = self.cru_guardado(nome, RecordType::CNAME).filter(|c| matches!(c.dado, Dado::Tem { .. })) {
                    let mut x = (*c).clone(); if let Dado::Tem { apelido, .. } = &mut x.dado { *apelido = true; }
                    return Ok(Arc::new(x));
                }
            }
            let k = chave(nome, tipo, 0);
            if let Some((e, ate)) = self.falhas.lock().unwrap().get(&k) { if *ate > Instant::now() { return Err(e.clone()); } }
            let p = p.descer(nome, tipo)?;
            let mut r = self.descer(nome, tipo, &p).await;
            if !basico(tipo) && matches!(r, Err(Erro::SemResposta)) {
                // ninguém respondeu ao tipo (usda.gov ignora HTTPS): se o nome for apelido, o destino pode ter; se não, é como não haver
                if let Ok(c) = self.buscar(nome, RecordType::A, &p).await {
                    let agora = Instant::now();
                    r = Ok(match &c.dado { Dado::Tem { apelido: true, .. } => c, _ => Arc::new(Cru { dado: Dado::Nao { inexistente: false, soa: None }, provas: vec![], desde: agora, ate: agora + Duration::from_secs(SEM_SOA_S.into()) }) });
                }
            }
            // o limite é deste pedido, não do nome: outro pode ter mais sorte
            if let Err(e @ Erro::SemResposta) = &r { if p.caminho.len() == 1 { self.falhas.lock().unwrap().put(k, (e.clone(), Instant::now() + FALHA_VALE)); } }
            r
        })
    }
    async fn descer(&self, nome: &Name, tipo: RecordType, p: &Pedido) -> R<Arc<Cru>> {
        // o DS de uma zona é respondido pelo pai
        let onde = if tipo == RecordType::DS && !nome.is_root() { nome.base_name() } else { nome.clone() };
        let (mut z, mut voltou) = (self.zona_de(&onde), false);
        let so_passa = p.so_passa && p.caminho.len() == 1 && !matches!(tipo, RecordType::DS | RecordType::DNSKEY);
        for _ in 0..MAX_DESCIDAS {
            match self.perguntar_zona(&z, nome, tipo, p).await {
                Ok(Classe::Resposta(l)) => {
                    let mut achado = None;
                    for (n, t, c) in l {
                        let direto = n == *nome && t == tipo; let apelido = matches!(&c.dado, Dado::Tem { apelido: true, .. });
                        // DNAME vale por si; o CNAME que vem com ele é refeito aqui
                        if t == RecordType::DNAME && n != *nome { achado = Some(Arc::new(c)); break; }
                        let a = if direto && so_passa { Arc::new(c) } else { self.guardar(&n, t, c) };
                        if direto || (achado.is_none() && n == *nome && apelido) { achado = Some(a); }
                    }
                    return achado.ok_or(Erro::SemResposta);
                }
                Ok(Classe::Negativa(c)) => return Ok(if so_passa { Arc::new(c) } else { self.guardar(nome, tipo, c) }),
                Ok(Classe::Delegacao(nova, junto)) => {
                    for (n, t, c) in junto { self.guardar(&n, t, c); }
                    let nova = Arc::new(nova);
                    if let Some(g) = ZonaGuardada::fechar(&nova) { self.zonas.lock().unwrap().put(chave_zona(&nova.nome), g); }
                    z = nova;
                }
                Ok(Classe::NaoServe | Classe::Duvidosa(_)) => return Err(Erro::SemResposta),
                // ninguém da zona serviu. Se a delegação estava guardada pode ter mudado: esquece e desce de novo, uma vez
                Err(Erro::SemResposta) if !voltou && !z.nome.is_root() => {
                    voltou = true;
                    self.zonas.lock().unwrap().pop(&chave_zona(&z.nome));
                    z = self.zona_de(&z.nome.base_name());
                }
                Err(e) => return Err(e),
            }
        }
        Err(Erro::Limite)
    }

    /// Pergunta aos servidores da zona até um servir. Se o primeiro demora, pergunta também a outro; vale quem responder antes.
    async fn perguntar_zona(&self, z: &Zona, nome: &Name, tipo: RecordType, p: &Pedido) -> R<Classe> {
        let mut fila: Vec<IpAddr> = z.cola.values().flatten().filter(|ip| self.pode(ip)).copied().collect();
        // nomes sem endereço do pai: o que já sabemos deles
        let mut faltam: Vec<&Name> = vec![];
        for n in z.ns.iter().filter(|n| !z.cola.contains_key(*n)) {
            let sei: Vec<IpAddr> = [RecordType::A, RecordType::AAAA].iter().filter_map(|t| self.cru_guardado(n, *t)).flat_map(|c| match &c.dado { Dado::Tem { regs, .. } => regs.iter().filter_map(ip_de).collect(), _ => vec![] }).filter(|ip| self.pode(ip)).collect();
            if sei.is_empty() { faltam.push(n) } else { fila.extend(sei) }
        }
        fila.sort(); fila.dedup();
        let evitar = p.evitar.lock().unwrap().clone();
        if fila.iter().any(|ip| !evitar.contains(ip)) { fila.retain(|ip| !evitar.contains(ip)); }
        self.rede.ordenar(&mut fila);
        let mut segunda: Vec<IpAddr> = fila.clone();
        fila.reverse();   // tira do fim
        let mut procurando: FuturesUnordered<Fut<'_, R<Vec<IpAddr>>>> = FuturesUnordered::new();
        let mut voando = FuturesUnordered::new();
        let (mut limite, mut repetiu, mut lancar) = (false, false, true);
        // endereços que o pai deu podem estar velhos (richylam.org): se nenhum servir, procura os atuais dos mesmos nomes
        let mut com_cola: Vec<&Name> = z.ns.iter().filter(|n| z.cola.contains_key(*n) && !n.is_root()).collect();
        let mut duvidosa: Option<Cru> = None;
        let mut relogio = tokio::time::Instant::now();
        loop {
            // endereços novos só quando os conhecidos acabaram e não resolveram
            if fila.is_empty() && procurando.is_empty() && !faltam.is_empty() && (lancar || voando.is_empty()) {
                for n in faltam.drain(..faltam.len().min(3)) { procurando.push(Box::pin(self.enderecos(n, p))); }
            }
            if voando.is_empty() && fila.is_empty() && procurando.is_empty() {
                // ninguém disse coisa melhor (www.bloombergindustry.com, qh-cdn.com)
                if let Some(c) = duvidosa { return Ok(Classe::Negativa(c)); }
                if faltam.is_empty() && !com_cola.is_empty() && !limite && basico(tipo) { faltam.append(&mut com_cola); continue; }
                // todos falharam: uma segunda volta, porque um pacote se perde. Com o pacote simples: há quem descarte o outro sem avisar
                if repetiu || segunda.is_empty() || limite || !basico(tipo) { return Err(if limite { Erro::Limite } else { Erro::SemResposta }); }
                repetiu = true; self.rede.ordenar(&mut segunda); segunda.truncate(4); fila = segunda.iter().rev().copied().collect();
            }
            if lancar || voando.is_empty() {
                if let Some(ip) = fila.pop() {
                    if p.perguntas.fetch_add(1, Relaxed) >= MAX_PERGUNTAS { limite = true; fila.clear(); faltam.clear(); continue; }
                    voando.push(async move { (ip, self.rede.perguntar(ip, nome, tipo, p.outra, repetiu, if basico(tipo) { PRAZO } else { PRAZO_TIPO_NOVO }).await) });
                    relogio = tokio::time::Instant::now() + self.rede.paciencia(ip);
                }
                lancar = false;
            }
            tokio::select! {
                Some((ip, r)) = voando.next(), if !voando.is_empty() => {
                    match self.serviu(ip, r, z, nome, tipo) { Some(Classe::Duvidosa(c)) => duvidosa = Some(c), Some(c) => { p.responderam.lock().unwrap().push(ip); return Ok(c) } None => {} }
                    lancar = true;
                }
                Some(r) = procurando.next(), if !procurando.is_empty() => match r {
                    Ok(ips) => {
                        let mut ips: Vec<IpAddr> = ips.into_iter().filter(|ip| self.pode(ip) && !segunda.contains(ip)).collect();
                        self.rede.ordenar(&mut ips); segunda.extend(&ips); fila.extend(ips.into_iter().rev());
                    }
                    Err(Erro::Limite) => limite = true,
                    Err(_) => {}
                },
                // este demora: pergunta também ao próximo, sem abandonar o primeiro
                _ = tokio::time::sleep_until(relogio), if !voando.is_empty() && voando.len() < 4 && (!fila.is_empty() || (!faltam.is_empty() && procurando.is_empty())) => lancar = true,
            }
        }
    }
    fn serviu(&self, ip: IpAddr, r: Result<Message, rede::Falha>, z: &Zona, nome: &Name, tipo: RecordType) -> Option<Classe> {
        match r {
            Ok(m) => match classificar(&m, &z.nome, nome, tipo) {
                Classe::NaoServe => { tracing::trace!(%ip, zona = %z.nome, %nome, %tipo, rcode = ?m.metadata.response_code, "não serve"); self.rede.nao_serviu(ip); None }
                c => Some(c),
            },
            Err(e) => { tracing::trace!(%ip, zona = %z.nome, %nome, %tipo, ?e, "sem resposta"); None }
        }
    }
    /// Endereços de um servidor de nomes. IPv4 basta; o IPv6 só é procurado se não houver.
    async fn enderecos(&self, nome: &Name, p: &Pedido) -> R<Vec<IpAddr>> {
        let tipos: &[RecordType] = if self.ipv6_em_uso() { &[RecordType::A, RecordType::AAAA] } else { &[RecordType::A] };
        let mut erro = Erro::SemResposta;
        for t in tipos {
            let (mut n, mut p) = (nome.clone(), p.clone());
            for _ in 0..3 {   // apelido em servidor de nomes é proibido, mas existe
                match self.buscar(&n, *t, &p).await {
                    Ok(c) => match &c.dado {
                        Dado::Tem { regs, apelido: false, .. } => { let l: Vec<IpAddr> = regs.iter().filter_map(ip_de).collect(); if !l.is_empty() { return Ok(l); } break; }
                        Dado::Tem { regs, .. } => match destino(regs, &n) { Some(d) => { p = p.descer(&n, RecordType::CNAME)?; n = d; } None => break },
                        Dado::Nao { .. } => break,
                    },
                    Err(e) => { erro = e; break; }
                }
            }
        }
        Err(erro)
    }

    // ---------- validar ----------
    fn estado(&self, z: &Name) -> Option<Estado> {
        let mut l = self.estados.lock().unwrap(); let c = chave_zona(z);
        match l.get(&c) { Some((e, ate)) if *ate > Instant::now() => Some(e.clone()), Some(_) => { l.pop(&c); None } None => None }
    }
    fn anotar(&self, z: &Name, e: Estado, ate: Instant) { self.estados.lock().unwrap().put(chave_zona(z), (e, ate.min(Instant::now() + Duration::from_secs(HORA)))); }

    async fn chaves_da_raiz(&self, p: &Pedido) -> R<Arc<Vec<DNSKEY>>> {
        let r = Name::root();
        if let Some(Estado::Segura(k)) = self.estado(&r) { return Ok(k); }
        let c = self.buscar(&r, RecordType::DNSKEY, p).await?;
        let Dado::Tem { regs, sigs, .. } = &c.dado else { return Err(Erro::SemResposta) };
        let todas: Vec<DNSKEY> = regs.iter().filter_map(prova::chave).cloned().collect();
        let fortes: Vec<DNSKEY> = todas.iter().filter(|k| self.op.ancoras.contains(k.public_key())).cloned().collect();
        if conferir(regs, sigs, &r, &fortes, agora_unix(), &p.contas).is_none() { self.esquecer(&r, RecordType::DNSKEY); return Err(Erro::Forjado("a chave da raiz não confere com a âncora".into())); }
        let k = Arc::new(todas); self.anotar(&r, Estado::Segura(k.clone()), c.ate); Ok(k)
    }
    fn esquecer(&self, n: &Name, t: RecordType) { self.crus.lock().unwrap().pop(&chave(n, t, 0)); }

    /// Desce da raiz até o nome pela cadeia de DS.
    fn cadeia<'a>(&'a self, nome: &'a Name, p: &'a Pedido) -> Fut<'a, R<Cadeia>> {
        Box::pin(async move {
            if self.op.inseguros.iter().any(|d| d.zone_of(nome)) { return Ok(None); }
            let mut em = (Name::root(), self.chaves_da_raiz(p).await?);
            for k in 1..=nome.num_labels() {
                let z = nome.trim_to(k as usize);
                let e = match self.estado(&z) { Some(e) => e, None => self.descobrir(&z, &em.0, &em.1, p).await? };
                match e { Estado::Segura(c) => em = (z, c), Estado::Insegura => return Ok(None), Estado::SemCorte => {} }
            }
            Ok(Some(em))
        })
    }
    /// O que z é, visto da zona assinada logo acima.
    async fn descobrir(&self, z: &Name, pai: &Name, chaves: &[DNSKEY], p: &Pedido) -> R<Estado> {
        let forjado = |m: &str| Erro::Forjado(format!("{z}: {m}"));
        let c = self.buscar(z, RecordType::DS, p).await?;
        let (agora, mut ate) = (agora_unix(), c.ate);
        let e = match &c.dado {
            Dado::Tem { apelido: true, .. } => Estado::SemCorte,
            Dado::Tem { regs, sigs, .. } => {
                if conferir(regs, sigs, pai, chaves, agora, &p.contas).is_none() { self.esquecer(z, RecordType::DS); return Err(forjado("o DS não confere")); }
                let ds: Vec<&DS> = regs.iter().filter_map(|r| match &r.data { RData::DNSSEC(DNSSECRData::DS(d)) => Some(d), _ => None }).filter(|d| d.algorithm().is_supported() && d.digest_type().is_supported()).collect();
                if ds.is_empty() { Estado::Insegura } else {   // só algoritmos que não conhecemos: como sem assinatura (RFC 4035 5.2)
                    let kc = self.buscar(z, RecordType::DNSKEY, p).await?;
                    let Dado::Tem { regs, sigs, apelido: false } = &kc.dado else { return Err(forjado("há DS, mas não há DNSKEY")) };
                    let todas: Vec<DNSKEY> = regs.iter().filter_map(prova::chave).cloned().collect();
                    let fortes: Vec<DNSKEY> = todas.iter().filter(|k| ds.iter().take(12).any(|d| d.algorithm() == algoritmo(k) && k.calculate_key_tag().ok() == Some(d.key_tag()) && d.covers(z, k).unwrap_or(false))).cloned().collect();
                    if conferir(regs, sigs, z, &fortes, agora, &p.contas).is_none() {
                        // a chave que o DS aponta é curta demais para valer (ahau.edu.cn): como algoritmo que não conhecemos
                        if prova::chave_curta(sigs.iter(), &fortes) { self.anotar(z, Estado::Insegura, ate.min(kc.ate)); return Ok(Estado::Insegura); }
                        self.esquecer(z, RecordType::DNSKEY); self.esquecer(z, RecordType::DS); return Err(forjado("a DNSKEY não confere com o DS")); }
                    ate = ate.min(kc.ate); Estado::Segura(Arc::new(todas))
                }
            }
            Dado::Nao { .. } => {
                let ok = self.provas_conferidas(&c.provas, pai, chaves, p);
                let pr = Provas::novas(pai, &ok);
                if pr.voltas_demais() { Estado::Insegura } else {
                    match pr.corte(z) { Corte::Inseguro => Estado::Insegura, Corte::Nenhum => Estado::SemCorte, Corte::Falta => { self.esquecer(z, RecordType::DS); return Err(forjado("falta a prova de que não há DS")); } }
                }
            }
        };
        self.anotar(z, e.clone(), ate);
        Ok(e)
    }
    /// Os NSEC/NSEC3 (e o SOA) cuja assinatura vale.
    fn provas_conferidas(&self, provas: &[Record], zona: &Name, chaves: &[DNSKEY], p: &Pedido) -> Vec<Record> {
        conjuntos(provas, zona).into_iter().filter(|x| conferir(&x.2, &x.3, zona, chaves, agora_unix(), &p.contas).is_some()).flat_map(|x| x.2).collect()
    }
    fn quem_assinou<'a>(sigs: impl Iterator<Item = &'a Record>, dono: &Name) -> Option<Name> { sigs.filter_map(prova::assinatura).map(|s| s.input().signer_name.to_lowercase()).find(|z| z.zone_of(dono)) }

    /// Este dado cru vale? Assinado e conferido, provadamente sem assinatura, ou forjado (erro).
    async fn validar(&self, c: &Cru, nome: &Name, tipo: RecordType, p: &Pedido) -> R<(Proof, u32)> {
        const LIVRE: u32 = u32::MAX;
        if !self.op.dnssec { return Ok((Proof::Indeterminate, LIVRE)); }
        match &c.dado {
            Dado::Tem { regs, sigs, .. } => {
                let dono = regs[0].name.to_lowercase();
                // quem assina o DS é o pai
                let ate_onde = Self::quem_assinou(sigs.iter(), &dono).unwrap_or_else(|| if tipo == RecordType::DS && !dono.is_root() { dono.base_name() } else { dono.clone() });
                let Some((zona, chaves)) = self.cadeia(&ate_onde, p).await? else { return Ok((Proof::Insecure, LIVRE)) };
                let v = conferir(regs, sigs, &zona, &chaves, agora_unix(), &p.contas);
                if v.is_none() && prova::chave_curta(sigs.iter(), &chaves) { return Ok((Proof::Insecure, LIVRE)); }
                let v = v.ok_or_else(|| Erro::Forjado(format!("{dono} {}: assinatura não confere em {zona}", regs[0].record_type())))?;
                if v.partes < dono.num_labels() {
                    let ok = self.provas_conferidas(&c.provas, &zona, &chaves, p); let pr = Provas::novas(&zona, &ok);
                    if pr.voltas_demais() { return Ok((Proof::Insecure, LIVRE)); }
                    if !pr.coringa_vale(&dono, v.partes) { return Err(Erro::Forjado(format!("{dono}: coringa sem a prova"))); }
                }
                Ok((Proof::Secure, v.ttl))
            }
            Dado::Nao { inexistente, .. } => {
                let ate_onde = Self::quem_assinou(c.provas.iter(), nome).unwrap_or_else(|| if tipo == RecordType::DS && !nome.is_root() { nome.base_name() } else { nome.clone() });
                let Some((zona, chaves)) = self.cadeia(&ate_onde, p).await? else { return Ok((Proof::Insecure, LIVRE)) };
                let ok = self.provas_conferidas(&c.provas, &zona, &chaves, p); let pr = Provas::novas(&zona, &ok);
                if pr.voltas_demais() || (pr.vazias() && prova::chave_curta(c.provas.iter(), &chaves)) { return Ok((Proof::Insecure, LIVRE)); }
                match if *inexistente { pr.nao_existe(nome) } else { pr.sem_dado(nome, tipo) } {
                    Negativa::Provada => Ok((Proof::Secure, LIVRE)), Negativa::SemAssinatura => Ok((Proof::Insecure, LIVRE)),
                    Negativa::Falta => Err(Erro::Forjado(format!("{nome} {tipo}: negativa sem prova em {zona} ({})", if pr.vazias() { "nenhum NSEC conferido" } else { "o NSEC não cobre" }))),
                }
            }
        }
    }

    // ---------- responder ----------
    async fn resolver(&self, nome: &Name, tipo: RecordType, com_sigs: bool) -> R<Answer> {
        let (mut n, mut saida, mut ttl_total, mut vistos) = (nome.to_lowercase(), vec![], u32::MAX, vec![]);
        let mut base = Pedido::novo(); base.so_passa = true;
        for _ in 0..MAX_APELIDOS {
            if vistos.contains(&n) { return Err(Erro::Limite); }
            vistos.push(n.clone());
            let mut c = self.buscar(&n, tipo, &base).await?;
            let mut v = self.validar(&c, &n, tipo, &base).await;
            for _ in 1..MAX_CONFERIR {
                let Err(Erro::Forjado(m)) = &v else { break };
                // pode ter sido um servidor atrasado, ou que estraga o registro (dois dos quatro de d-zone.ca): refaz com outros
                tracing::debug!(motivo = %m, "não validou; tentando com outros servidores");
                for t in [tipo, RecordType::CNAME] { self.esquecer(&n, t); }
                // as chaves também: a zona pode ter acabado de trocá-las
                for k in 2..=n.num_labels() { let z = n.trim_to(k as usize); self.estados.lock().unwrap().pop(&chave_zona(&z)); for t in [RecordType::DS, RecordType::DNSKEY] { self.esquecer(&z, t); } }
                base.outra = true;
                let ruins = std::mem::take(&mut *base.responderam.lock().unwrap()); base.evitar.lock().unwrap().extend(ruins);
                match self.buscar(&n, tipo, &base).await { Ok(x) => c = x, Err(_) => break }
                v = self.validar(&c, &n, tipo, &base).await;
            }
            base.outra = false; base.responderam.lock().unwrap().clear(); base.evitar.lock().unwrap().clear();
            if let Err(e @ Erro::Forjado(_)) = &v { self.falhas.lock().unwrap().put(chave(&n, tipo, 0), (e.clone(), Instant::now() + FORJADO_VALE)); }
            let (prova, teto) = v?;   // o dado assinado não vale mais que a assinatura (RFC 4035 5.3.3)
            let passou = c.desde.elapsed().as_secs() as u32;
            let pronto = |r: &Record| { let mut r = r.clone(); r.ttl = r.ttl.min(teto).saturating_sub(passou); r.proof = prova; r };
            match &c.dado {
                Dado::Tem { regs, sigs, apelido } => {
                    let ttl = menor_ttl(regs).min(teto).saturating_sub(passou); ttl_total = ttl_total.min(ttl);
                    saida.extend(regs.iter().map(&pronto).map(|mut r| { r.ttl = ttl; r }));
                    if com_sigs { saida.extend(sigs.iter().map(&pronto)); }
                    if !*apelido { return Ok(Answer { rcode: ResponseCode::NoError, answers: saida, authority: vec![], ttl: Duration::from_secs(ttl_total.into()) }); }
                    let Some(d) = destino(regs, &n) else { return Err(Erro::SemResposta) };
                    if regs[0].record_type() == RecordType::DNAME { let mut r = Record::from_rdata(n.clone(), ttl, RData::CNAME(rdata::CNAME(d.clone()))); r.proof = prova; saida.push(r); }
                    n = d;
                    base.so_passa = false;   // o destino pode servir a outros apelidos
                }
                Dado::Nao { inexistente, soa } => {
                    let t = soa.as_ref().map_or(SEM_SOA_S, |r| match &r.data { RData::SOA(s) => r.ttl.min(s.minimum), _ => SEM_SOA_S }).saturating_sub(passou);
                    let mut aut: Vec<Record> = soa.iter().map(&pronto).map(|mut r| { r.ttl = t; r }).collect();
                    if com_sigs { aut.extend(c.provas.iter().map(&pronto)); }
                    return Ok(Answer { rcode: if *inexistente { ResponseCode::NXDomain } else { ResponseCode::NoError }, answers: saida, authority: aut, ttl: Duration::from_secs(t.min(ttl_total).into()) });
                }
            }
        }
        Err(Erro::Limite)
    }
}

/// A resposta só sai como conferida (bit AD) se tudo nela foi: o apelido, o destino e também a negativa no fim da cadeia.
fn tudo_ou_nada(a: &mut Answer) {
    let todos = || a.answers.iter().chain(&a.authority);
    if todos().all(|r| r.proof == Proof::Secure) && !(a.authority.is_empty() && a.answers.last().is_none_or(|r| r.record_type() == RecordType::CNAME)) { return; }
    for r in a.answers.iter_mut().chain(a.authority.iter_mut()).filter(|r| r.proof == Proof::Secure) { r.proof = Proof::Insecure; }
}
fn algoritmo(k: &DNSKEY) -> hickory_proto::dnssec::Algorithm { use hickory_proto::dnssec::PublicKey; k.public_key().algorithm() }
/// Para onde o CNAME aponta, ou o nome trocado pelo DNAME.
fn destino(regs: &[Record], n: &Name) -> Option<Name> {
    match &regs.first()?.data {
        RData::CNAME(c) => Some(c.0.to_lowercase()),
        RData::Unknown { .. } => dname(regs.first()?, n),
        _ => None,
    }
}
fn dname(r: &Record, n: &Name) -> Option<Name> {
    // a biblioteca não conhece o DNAME: o conteúdo é só o nome, sem compressão (RFC 6672)
    let RData::Unknown { code: RecordType::DNAME, rdata } = &r.data else { return None };
    let d = <Name as hickory_proto::serialize::binary::BinDecodable>::from_bytes(&rdata.anything).ok()?;
    let sobra = n.num_labels().checked_sub(r.name.num_labels())? as usize;
    Name::from_labels(n.iter().take(sobra)).ok()?.append_domain(&d.to_lowercase()).ok()
}

#[async_trait]
impl Upstream for Motor {
    async fn resolve(&self, q: Query, dnssec_ok: bool) -> Answer {
        match self.resolver(q.name(), q.query_type(), dnssec_ok).await {
            Ok(mut a) => {
                tudo_ou_nada(&mut a);
                // o cliente vê o nome como perguntou
                for r in a.answers.iter_mut().filter(|r| r.name == *q.name()) { r.name = q.name().clone(); }
                a
            }
            Err(e) => { tracing::debug!(nome = %q.name(), tipo = %q.query_type(), ?e, "motor: sem resposta"); Answer::servfail() }
        }
    }
}

#[cfg(test)]
mod testes {
    use super::*;
    use hickory_proto::op::OpCode;
    fn n(s: &str) -> Name { Name::from_ascii(s).unwrap() }
    fn a(nome: &str, ip: [u8; 4]) -> Record { Record::from_rdata(n(nome), 300, RData::A(rdata::A(ip.into()))) }
    fn ns(zona: &str, s: &str) -> Record { Record::from_rdata(n(zona), 300, RData::NS(rdata::NS(n(s)))) }
    fn apelido(de: &str, para: &str) -> Record { Record::from_rdata(n(de), 300, RData::CNAME(rdata::CNAME(n(para)))) }
    fn soa(z: &str) -> Record { Record::from_rdata(n(z), 300, RData::SOA(rdata::SOA::new(n("ns."), n("eu."), 1, 1, 1, 1, 60))) }
    fn msg(aa: bool, rc: ResponseCode, r: Vec<Record>, aut: Vec<Record>, ad: Vec<Record>) -> Message {
        let mut m = Message::response(1, OpCode::Query); m.metadata.authoritative = aa; m.metadata.response_code = rc;
        m.insert_answers(r); m.insert_authorities(aut); m.insert_additionals(ad); m
    }
    fn cl(m: &Message, zona: &str, nome: &str, t: RecordType) -> Classe { classificar(m, &n(zona), &n(nome), t) }
    const OK: ResponseCode = ResponseCode::NoError;

    #[test]
    fn delegacao_so_aceita_endereco_de_dentro_da_zona() {
        let m = msg(false, OK, vec![], vec![ns("loja.com.", "ns1.loja.com."), ns("loja.com.", "ns.banco.org.")], vec![a("ns1.loja.com.", [9, 9, 9, 1]), a("ns.banco.org.", [6, 6, 6, 6]), a("www.google.com.", [6, 6, 6, 6])]);
        let Classe::Delegacao(z, _) = cl(&m, "com.", "www.loja.com.", RecordType::A) else { panic!() };
        assert_eq!(z.nome, n("loja.com.")); assert_eq!(z.ns.len(), 2);
        assert_eq!(z.cola.keys().collect::<Vec<_>>(), vec![&n("ns1.loja.com.")]);   // o banco.org não é do .com, e o google não é servidor da zona
    }
    #[test]
    fn delegacao_para_cima_ou_para_o_lado_nao_serve() {
        for dona in ["com.", ".", "outra.com."] {
            let m = msg(false, OK, vec![], vec![ns(dona, "ns.mal.com.")], vec![]);
            assert!(matches!(cl(&m, "loja.com.", "www.loja.com.", RecordType::A), Classe::NaoServe), "{dona}");
        }
    }
    #[test]
    fn resposta_de_fora_da_zona_e_ignorada() {
        let m = msg(true, OK, vec![apelido("www.loja.com.", "www.banco.com."), a("www.banco.com.", [6, 6, 6, 6])], vec![], vec![]);
        let Classe::Resposta(l) = cl(&m, "loja.com.", "www.loja.com.", RecordType::A) else { panic!() };
        assert_eq!(l.len(), 1); assert_eq!(l[0].1, RecordType::CNAME);
    }
    #[test]
    fn negativa_precisa_de_soa_ou_de_autoridade() {
        assert!(matches!(cl(&msg(false, OK, vec![], vec![], vec![]), "loja.com.", "x.loja.com.", RecordType::A), Classe::Duvidosa(_)));
        assert!(matches!(cl(&msg(false, OK, vec![], vec![ns(".", "a.root.")], vec![]), "loja.com.", "x.loja.com.", RecordType::A), Classe::NaoServe));
        assert!(matches!(cl(&msg(false, OK, vec![], vec![], vec![]), "com.", "loja.com.", RecordType::DS), Classe::NaoServe));
        assert!(matches!(cl(&msg(true, ResponseCode::NXDomain, vec![], vec![soa("loja.com.")], vec![]), "loja.com.", "x.loja.com.", RecordType::A), Classe::Negativa(Cru { dado: Dado::Nao { inexistente: true, .. }, .. })));
        assert!(matches!(cl(&msg(true, ResponseCode::Refused, vec![], vec![soa("loja.com.")], vec![]), "loja.com.", "x.loja.com.", RecordType::A), Classe::NaoServe));
        assert!(matches!(cl(&msg(true, ResponseCode::NotImp, vec![], vec![], vec![]), "loja.com.", "x.loja.com.", RecordType::HTTPS), Classe::Duvidosa(_)));
        assert!(matches!(cl(&msg(true, ResponseCode::NotImp, vec![], vec![], vec![]), "loja.com.", "x.loja.com.", RecordType::A), Classe::NaoServe));
        assert!(matches!(cl(&msg(true, OK, vec![a("x.loja.com.", [1, 1, 1, 1])], vec![], vec![]), "loja.com.", "x.loja.com.", RecordType::AAAA), Classe::Duvidosa(_)));
        assert!(matches!(cl(&msg(true, OK, vec![a("y.loja.com.", [1, 1, 1, 1])], vec![], vec![]), "loja.com.", "x.loja.com.", RecordType::AAAA), Classe::NaoServe));
        // SOA de zona que não contém o nome não vale
        assert!(matches!(cl(&msg(false, OK, vec![], vec![soa("y.loja.com.")], vec![]), "loja.com.", "x.loja.com.", RecordType::A), Classe::NaoServe));
    }
    #[test]
    fn ds_negado_pela_propria_filha_nao_vale() {
        assert!(matches!(cl(&msg(true, OK, vec![], vec![soa("loja.com.")], vec![]), "com.", "loja.com.", RecordType::DS), Classe::NaoServe));
        assert!(matches!(cl(&msg(true, OK, vec![], vec![soa("com.")], vec![]), "com.", "loja.com.", RecordType::DS), Classe::Negativa(_)));
    }
    #[test]
    fn chave_de_zona_com_apelido_no_topo() {
        let k = Record::from_rdata(n("loja.com."), 60, RData::CNAME(rdata::CNAME(n("cdn.net."))));
        // a resposta à DNSKEY não pode ser o apelido
        assert!(matches!(cl(&msg(true, OK, vec![k.clone()], vec![], vec![]), "loja.com.", "loja.com.", RecordType::DNSKEY), Classe::NaoServe));
        assert!(matches!(cl(&msg(true, OK, vec![k], vec![], vec![]), "loja.com.", "loja.com.", RecordType::A), Classe::Resposta(_)));
        let m = Motor::novo(Opcoes::novas(vec![]), false);
        let c = Cru { dado: Dado::Tem { regs: vec![apelido("loja.com.", "cdn.net.")], sigs: vec![], apelido: true }, provas: vec![], desde: Instant::now(), ate: Instant::now() + Duration::from_secs(60) };
        m.guardar(&n("loja.com."), RecordType::CNAME, c);
        let rt = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
        assert!(rt.block_on(m.buscar(&n("loja.com."), RecordType::A, &Pedido::novo())).is_ok());
        assert!(rt.block_on(m.buscar(&n("loja.com."), RecordType::DNSKEY, &Pedido::novo())).is_err());
    }
    #[test]
    fn dname_troca_o_fim_do_nome() {
        let alvo = n("novo.net.").to_lowercase();
        let mut b = vec![]; for r in alvo.iter() { b.push(r.len() as u8); b.extend_from_slice(r); } b.push(0);
        let r = Record::from_rdata(n("velho.com."), 60, RData::Unknown { code: RecordType::DNAME, rdata: rdata::NULL::with(b) });
        assert_eq!(destino(&[r], &n("a.b.velho.com.")), Some(n("a.b.novo.net.")));
    }
    #[test]
    fn so_sai_conferida_se_tudo_foi() {
        let com = |mut r: Record, p| { r.proof = p; r };
        let faz = |answers: Vec<Record>, authority: Vec<Record>| { let mut x = Answer { rcode: OK, answers, authority, ttl: Duration::ZERO }; tudo_ou_nada(&mut x); x.answers.iter().chain(&x.authority).all(|r| r.proof == Proof::Secure) };
        use Proof::*;
        assert!(faz(vec![com(apelido("a.", "b."), Secure), com(a("b.", [1, 1, 1, 1]), Secure)], vec![]));
        assert!(!faz(vec![com(apelido("a.", "b."), Secure), com(a("b.", [1, 1, 1, 1]), Insecure)], vec![]));
        assert!(!faz(vec![com(apelido("a.", "b."), Secure)], vec![com(soa("b."), Insecure)]));   // s.opoxv.com
        assert!(!faz(vec![com(apelido("a.", "b."), Secure)], vec![]));   // negativa sem SOA no fim
        assert!(faz(vec![], vec![com(soa("b."), Secure)]));
    }
    #[test]
    fn guardado_abre_igual() {
        let agora = Instant::now();
        for dado in [Dado::Tem { regs: vec![a("x.ex.", [1, 1, 1, 1]), a("x.ex.", [1, 1, 1, 2])], sigs: vec![], apelido: false }, Dado::Tem { regs: vec![apelido("x.ex.", "y.ex.")], sigs: vec![soa("s.")], apelido: true },
            Dado::Nao { inexistente: true, soa: Some(soa("ex.")) }, Dado::Nao { inexistente: false, soa: None }] {
            let c = Cru { dado, provas: vec![ns("p.ex.", "q.")], desde: agora, ate: agora };
            assert_eq!(format!("{:?}", CruGuardado::fechar(&c).unwrap().abrir().unwrap()), format!("{c:?}"));
        }
        let z = Zona { nome: n("ex."), ns: vec![n("a.ex."), n("b.org.")], cola: HashMap::from([(n("a.ex."), vec!["9.9.9.9".parse().unwrap(), "2620:fe::9".parse().unwrap()])]), ate: agora };
        let v = ZonaGuardada::fechar(&z).unwrap().abrir(n("ex.")).unwrap();
        assert_eq!((v.ns, v.cola), (z.ns, z.cola));
    }
    /// Servidor de mentira em 127.0.0.x:porta, com uma resposta fixa por servidor.
    async fn falso(ip: &str, porta: u16, conta: Arc<AtomicU32>, f: impl Fn(&Query) -> Message + Send + 'static) {
        let s = tokio::net::UdpSocket::bind((ip.parse::<IpAddr>().unwrap(), porta)).await.unwrap();
        tokio::spawn(async move { let mut b = [0u8; 1500]; loop {
            let (t, de) = s.recv_from(&mut b).await.unwrap(); let q = Message::from_vec(&b[..t]).unwrap(); conta.fetch_add(1, Relaxed);
            let mut m = f(&q.queries[0]); m.metadata.id = q.metadata.id; m.queries = q.queries.clone(); let _ = s.send_to(&m.to_vec().unwrap(), de).await;
        } });
    }
    fn motor_local(porta: u16) -> Motor { Motor::novo(Opcoes { porta, dnssec: false, so_publicos: false, ..Opcoes::novas(vec!["127.0.0.1".parse().unwrap()]) }, false) }

    #[tokio::test]
    async fn desce_da_raiz_e_pula_servidor_que_nao_serve() {
        let (c, porta) = (Arc::new(AtomicU32::new(0)), 35311);
        falso("127.0.0.1", porta, c.clone(), |_| msg(false, OK, vec![], vec![ns("ex.", "n1.ex."), ns("ex.", "n2.ex.")], vec![a("n1.ex.", [127, 0, 0, 2]), a("n2.ex.", [127, 0, 0, 3])])).await;
        falso("127.0.0.2", porta, c.clone(), |_| msg(false, ResponseCode::Refused, vec![], vec![], vec![])).await;
        falso("127.0.0.3", porta, c.clone(), |q| msg(true, OK, vec![Record::from_rdata(q.name().clone(), 60, RData::A(rdata::A::new(9, 9, 9, 9)))], vec![], vec![])).await;
        let m = motor_local(porta);
        for nome in ["www.ex.", "a.b.ex."] { let r = m.resolver(&n(nome), RecordType::A, false).await.unwrap(); assert_eq!(r.answers.len(), 1); }
        assert_eq!(m.guardados()[1], 1);   // a delegação ficou guardada: a raiz só foi perguntada uma vez
    }
    #[tokio::test]
    async fn evita_quem_deu_resposta_que_nao_conferiu() {
        let (ruim, bom, porta) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicU32::new(0)), 35312);
        falso("127.0.0.2", porta, ruim.clone(), |_| msg(true, OK, vec![a("x.ex.", [6, 6, 6, 6])], vec![], vec![])).await;
        falso("127.0.0.3", porta, bom.clone(), |_| msg(true, OK, vec![a("x.ex.", [9, 9, 9, 9])], vec![], vec![])).await;
        let m = motor_local(porta);
        let z = Zona { nome: n("ex."), ns: vec![n("n1.ex.")], cola: HashMap::from([(n("n1.ex."), vec!["127.0.0.2".parse().unwrap(), "127.0.0.3".parse().unwrap()])]), ate: Instant::now() + Duration::from_secs(60) };
        let p = Pedido::novo(); p.evitar.lock().unwrap().push("127.0.0.2".parse().unwrap());
        for _ in 0..10 { assert!(matches!(m.perguntar_zona(&z, &n("x.ex."), RecordType::A, &p).await, Ok(Classe::Resposta(_)))); }
        assert_eq!((ruim.load(Relaxed), bom.load(Relaxed)), (0, 10));
        // sem outro, pergunta a ele mesmo
        p.evitar.lock().unwrap().push("127.0.0.3".parse().unwrap());
        assert!(m.perguntar_zona(&z, &n("x.ex."), RecordType::A, &p).await.is_ok());
    }
    #[tokio::test]
    async fn vazio_sem_soa_so_vale_se_ninguem_disser_melhor() {
        let (c, porta) = (Arc::new(AtomicU32::new(0)), 35313);
        falso("127.0.0.2", porta, c.clone(), |_| msg(false, OK, vec![], vec![], vec![])).await;
        falso("127.0.0.3", porta, c.clone(), |q| if q.name().to_ascii().starts_with("tem") { msg(true, OK, vec![a("tem.ex.", [9, 9, 9, 9])], vec![], vec![]) } else { msg(false, OK, vec![], vec![], vec![]) }).await;
        let m = motor_local(porta);
        let z = Zona { nome: n("ex."), ns: vec![n("n1.ex.")], cola: HashMap::from([(n("n1.ex."), vec!["127.0.0.2".parse().unwrap(), "127.0.0.3".parse().unwrap()])]), ate: Instant::now() + Duration::from_secs(60) };
        for _ in 0..8 { assert!(matches!(m.perguntar_zona(&z, &n("tem.ex."), RecordType::A, &Pedido::novo()).await, Ok(Classe::Resposta(_)))); }
        assert!(matches!(m.perguntar_zona(&z, &n("nada.ex."), RecordType::A, &Pedido::novo()).await, Ok(Classe::Negativa(_))));
    }
    #[tokio::test]
    async fn tipo_ignorado_pelo_servidor_segue_o_apelido() {
        let (c, porta) = (Arc::new(AtomicU32::new(0)), 35314);
        falso("127.0.0.1", porta, c.clone(), |q| match (q.query_type(), q.name().to_ascii().as_str()) {
            (RecordType::A, "www.ex.") => msg(true, OK, vec![apelido("www.ex.", "fim.ex.")], vec![], vec![]),
            (RecordType::HTTPS, "fim.ex.") => msg(true, OK, vec![], vec![soa("ex.")], vec![]),
            (RecordType::A, _) => msg(true, OK, vec![a("so.ex.", [9, 9, 9, 9])], vec![], vec![]),
            _ => msg(true, ResponseCode::ServFail, vec![], vec![], vec![]),
        }).await;
        let m = motor_local(porta);
        let r = m.resolver(&n("www.ex."), RecordType::HTTPS, false).await.unwrap();
        assert_eq!((r.rcode, r.answers.len(), r.authority.len()), (OK, 1, 1));
        assert!(m.resolver(&n("so.ex."), RecordType::HTTPS, false).await.unwrap().answers.is_empty());
        assert!(m.resolver(&n("so.ex."), RecordType::AAAA, false).await.is_err());   // tipo básico: erro é erro
    }
    #[tokio::test]
    async fn endereco_velho_no_pai_busca_o_atual() {
        let (c, porta) = (Arc::new(AtomicU32::new(0)), 35315);
        // a raiz delega ex. para um servidor de outra zona, com endereço que já não serve
        falso("127.0.0.1", porta, c.clone(), |q| if q.name().to_ascii().ends_with("ex.") { msg(false, OK, vec![], vec![ns("ex.", "n1.org.")], vec![a("n1.org.", [127, 0, 0, 2])]) } else { msg(true, OK, vec![a("n1.org.", [127, 0, 0, 3])], vec![], vec![]) }).await;
        falso("127.0.0.2", porta, c.clone(), |_| msg(false, ResponseCode::Refused, vec![], vec![], vec![])).await;
        falso("127.0.0.3", porta, c.clone(), |_| msg(true, OK, vec![a("www.ex.", [9, 9, 9, 9])], vec![], vec![])).await;
        assert_eq!(motor_local(porta).resolver(&n("www.ex."), RecordType::A, false).await.unwrap().answers.len(), 1);
    }
    #[test]
    fn nao_anda_em_circulos() {
        let p = Pedido::novo().descer(&n("a."), RecordType::A).unwrap();
        assert!(p.descer(&n("a."), RecordType::A).is_err());
        let mut p = Pedido::novo(); for i in 0..MAX_FUNDO { p = p.descer(&n(&format!("n{i}.")), RecordType::A).unwrap(); }
        assert!(p.descer(&n("mais."), RecordType::A).is_err());
    }
}
