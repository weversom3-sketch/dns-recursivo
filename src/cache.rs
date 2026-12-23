//! Cache de respostas próprio, na frente do recursor.
//! Guarda respostas positivas e negativas (NXDOMAIN e NODATA) até o TTL vencer,
//! com limite de entradas (descarta as menos usadas) e TTL mínimo/máximo.
//!
//! Como no Unbound:
//! - serve-expired: depois de vencida, a resposta ainda fica guardada por
//!   `serve_expired_ttl` e pode ser usada se a resolução nova falhar ou demorar;
//! - prefetch: quando falta menos de 10% do TTL, avisa para renovar em segundo plano.

use crate::upstream::Answer;
use hickory_proto::op::{Query, ResponseCode};
use crate::compacto::{chave, Chave, Compacto};
use hickory_proto::rr::Record;
use lru::LruCache;
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct CacheConfig {
    pub max_entries: usize,
    pub min_ttl: Duration,
    pub max_ttl: Duration,
    pub negative_max_ttl: Duration,
    /// Guarda respostas vencidas para usar se a internet falhar (serve-expired).
    pub serve_expired: bool,
    /// Por quanto tempo depois de vencer a resposta ainda pode ser usada.
    pub serve_expired_ttl: Duration,
    /// TTL que vai na resposta vencida entregue ao cliente (Unbound: 30).
    pub serve_expired_reply_ttl: u32,
    /// Renova em segundo plano os nomes perto de vencer.
    pub prefetch: bool,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_entries: 200_000,
            min_ttl: Duration::from_secs(0),
            max_ttl: Duration::from_secs(86_400),
            negative_max_ttl: Duration::from_secs(300),
            serve_expired: false,
            serve_expired_ttl: Duration::from_secs(86_400),
            serve_expired_reply_ttl: 30,
            prefetch: false,
        }
    }
}

/// Resultado de uma consulta ao cache.
#[derive(Debug, Clone)]
pub enum Achado {
    /// Dentro do TTL. `prefetch` = é hora de renovar em segundo plano.
    Valido { resposta: Answer, prefetch: bool },
    /// Vencida, mas ainda dentro do prazo do serve-expired.
    Vencido(Answer),
}

/// Resposta negativa vencida ainda serve de reserva por este tempo, e não pelas 24 h das outras: nomes inventados não enchem a memória.
const NEGATIVA_VENCIDA_VALE: Duration = Duration::from_secs(600);
/// Quantas das menos usadas a faxina olha por vez.
const FAXINA: usize = 20_000;

struct Entry {
    dados: Compacto,
    rcode: ResponseCode,
    stored_at: Instant,
    expires_at: Instant,
    /// Depois daqui não serve nem como vencida.
    fim: Instant,
    ttl: Duration,
    prefetch_pedido: bool,
}
impl Entry {
    fn abrir(&self) -> Option<Answer> { let [answers, authority, _] = self.dados.abrir()?; Some(Answer { rcode: self.rcode, answers, authority, ttl: self.ttl }) }
}

pub struct Cache {
    cfg: CacheConfig,
    inner: Mutex<LruCache<Chave, Entry>>,
}

impl Cache {
    pub fn new(cfg: CacheConfig) -> Self {
        let cap = NonZeroUsize::new(cfg.max_entries.max(1)).unwrap();
        Self { cfg, inner: Mutex::new(LruCache::new(cap)) }
    }

    fn key(q: &Query, dnssec_ok: bool) -> Chave {
        // a classe é sempre IN: o servidor recusa as outras antes
        chave(q.name(), q.query_type(), dnssec_ok as u8)
    }

    /// Tira o que já não serve nem como vencido, começando pelo menos usado.
    pub fn faxina(&self, now: Instant) -> usize {
        let mut l = self.inner.lock().unwrap();
        let mortas: Vec<Chave> = l.iter().rev().take(FAXINA).filter(|(_, e)| now >= e.fim).map(|(k, _)| k.clone()).collect();
        for k in &mortas { l.pop(k); }
        mortas.len()
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Devolve a resposta válida (TTLs já descontados do tempo em cache).
    pub fn get(&self, q: &Query, dnssec_ok: bool) -> Option<Answer> {
        self.get_at(q, dnssec_ok, Instant::now())
    }

    pub fn get_at(&self, q: &Query, dnssec_ok: bool, now: Instant) -> Option<Answer> {
        match self.consultar_at(q, dnssec_ok, now)? {
            Achado::Valido { resposta, .. } => Some(resposta),
            Achado::Vencido(_) => None,
        }
    }

    pub fn consultar(&self, q: &Query, dnssec_ok: bool) -> Option<Achado> {
        self.consultar_at(q, dnssec_ok, Instant::now())
    }

    pub fn consultar_at(&self, q: &Query, dnssec_ok: bool, now: Instant) -> Option<Achado> {
        let key = Self::key(q, dnssec_ok);
        let mut inner = self.inner.lock().unwrap();
        let entry = inner.get_mut(&key)?;
        if now >= entry.expires_at {
            if now < entry.fim {
                let mut a = entry.abrir()?;
                let t = self.cfg.serve_expired_reply_ttl;
                a.answers.iter_mut().chain(a.authority.iter_mut()).for_each(|r| r.ttl = t);
                a.ttl = Duration::from_secs(t as u64);
                return Some(Achado::Vencido(a));
            }
            inner.pop(&key);
            return None;
        }
        let restante = entry.expires_at - now;
        let prefetch = self.cfg.prefetch
            && !entry.prefetch_pedido
            && entry.ttl >= Duration::from_secs(10)
            && restante * 10 < entry.ttl;
        if prefetch {
            entry.prefetch_pedido = true;
        }
        let elapsed = now.duration_since(entry.stored_at).as_secs() as u32;
        let mut a = entry.abrir()?;
        a.answers.iter_mut().chain(a.authority.iter_mut()).for_each(|r| age(r, elapsed));
        a.ttl = restante;
        Some(Achado::Valido { resposta: a, prefetch })
    }

    pub fn insert(&self, q: &Query, dnssec_ok: bool, answer: &Answer) {
        self.insert_at(q, dnssec_ok, answer, Instant::now())
    }

    pub fn insert_at(&self, q: &Query, dnssec_ok: bool, answer: &Answer, now: Instant) {
        // SERVFAIL e outros erros não vão para o cache.
        let negative = match answer.rcode {
            ResponseCode::NoError => answer.answers.is_empty(),
            ResponseCode::NXDomain => true,
            _ => return,
        };
        let max = if negative { self.cfg.negative_max_ttl } else { self.cfg.max_ttl };
        let ttl = answer.ttl.clamp(self.cfg.min_ttl, max.max(self.cfg.min_ttl));
        if ttl.is_zero() {
            // TTL 0 (o Sicoob publica tudo assim): não vale como resposta guardada, mas com serve-expired fica
            // como vencida, para entregar se a consulta nova falhar ou demorar (o Unbound faz o mesmo).
            if self.cfg.serve_expired && !negative {
                self.guardar(q, dnssec_ok, answer, now, false);
            }
            return;
        }
        let mut stored = answer.clone();
        let cap = ttl.as_secs() as u32;
        stored
            .answers
            .iter_mut()
            .chain(stored.authority.iter_mut())
            .for_each(|r| r.ttl = r.ttl.min(cap).max(self.cfg.min_ttl.as_secs() as u32));
        stored.ttl = ttl;
        self.guardar(q, dnssec_ok, &stored, now, negative);
    }
    fn guardar(&self, q: &Query, dnssec_ok: bool, a: &Answer, now: Instant, negativa: bool) {
        let Some(dados) = Compacto::fechar([&a.answers, &a.authority, &[]]) else { return };
        let expires_at = now + a.ttl;
        let sobra = if !self.cfg.serve_expired { Duration::ZERO } else if negativa { self.cfg.serve_expired_ttl.min(NEGATIVA_VENCIDA_VALE) } else { self.cfg.serve_expired_ttl };
        let e = Entry { dados, rcode: a.rcode, stored_at: now, expires_at, fim: expires_at + sobra, ttl: a.ttl, prefetch_pedido: false };
        self.inner.lock().unwrap().put(Self::key(q, dnssec_ok), e);
    }
}

fn age(r: &mut Record, elapsed: u32) {
    r.ttl = r.ttl.saturating_sub(elapsed);
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{Name, RData, RecordType, rdata::A};
    use std::str::FromStr;

    fn q(name: &str) -> Query {
        Query::query(Name::from_str(name).unwrap(), RecordType::A)
    }

    fn a_answer(name: &str, ttl: u32) -> Answer {
        let rec = Record::from_rdata(Name::from_str(name).unwrap(), ttl, RData::A(A::new(192, 0, 2, 1)));
        Answer { rcode: ResponseCode::NoError, answers: vec![rec], authority: vec![], ttl: Duration::from_secs(ttl as u64) }
    }

    #[test]
    fn guarda_e_desconta_ttl() {
        let c = Cache::new(CacheConfig::default());
        let t0 = Instant::now();
        c.insert_at(&q("exemplo.com."), false, &a_answer("exemplo.com.", 300), t0);
        let a = c.get_at(&q("EXEMPLO.com."), false, t0 + Duration::from_secs(100)).unwrap();
        assert_eq!(a.answers[0].ttl, 200);
        assert!(c.get_at(&q("exemplo.com."), false, t0 + Duration::from_secs(301)).is_none());
    }

    #[test]
    fn respeita_ttl_maximo_e_negativo() {
        let cfg = CacheConfig { max_ttl: Duration::from_secs(60), negative_max_ttl: Duration::from_secs(10), ..Default::default() };
        let c = Cache::new(cfg);
        let t0 = Instant::now();
        c.insert_at(&q("a.com."), false, &a_answer("a.com.", 3600), t0);
        assert_eq!(c.get_at(&q("a.com."), false, t0).unwrap().answers[0].ttl, 60);
        let nx = Answer { rcode: ResponseCode::NXDomain, answers: vec![], authority: vec![], ttl: Duration::from_secs(900) };
        c.insert_at(&q("nao-existe.com."), false, &nx, t0);
        assert!(c.get_at(&q("nao-existe.com."), false, t0 + Duration::from_secs(9)).is_some());
        assert!(c.get_at(&q("nao-existe.com."), false, t0 + Duration::from_secs(11)).is_none());
    }

    #[test]
    fn serve_expired_entrega_vencida_com_ttl_30() {
        let cfg = CacheConfig { serve_expired: true, serve_expired_ttl: Duration::from_secs(3600), ..Default::default() };
        let c = Cache::new(cfg);
        let t0 = Instant::now();
        c.insert_at(&q("site.com."), false, &a_answer("site.com.", 60), t0);
        match c.consultar_at(&q("site.com."), false, t0 + Duration::from_secs(61)) {
            Some(Achado::Vencido(a)) => assert_eq!(a.answers[0].ttl, 30),
            outro => panic!("esperava vencida, veio {outro:?}"),
        }
        assert!(c.get_at(&q("site.com."), false, t0 + Duration::from_secs(61)).is_none());
        assert!(c.consultar_at(&q("site.com."), false, t0 + Duration::from_secs(60 + 3601)).is_none());
    }

    #[test]
    fn faxina_tira_so_o_que_nao_serve_mais() {
        let c = Cache::new(CacheConfig { serve_expired: true, ..Default::default() });
        let t0 = Instant::now();
        c.insert_at(&q("site.com."), false, &a_answer("site.com.", 60), t0);
        c.insert_at(&q("x1.site.com."), false, &Answer { rcode: ResponseCode::NXDomain, answers: vec![], authority: vec![], ttl: Duration::from_secs(60) }, t0);
        assert_eq!(c.faxina(t0 + Duration::from_secs(600)), 0);
        assert_eq!(c.faxina(t0 + Duration::from_secs(700)), 1);   // a inventada sai; o site fica de reserva por 24 h
        assert!(matches!(c.consultar_at(&q("site.com."), false, t0 + Duration::from_secs(700)), Some(Achado::Vencido(_))));
        assert_eq!(c.faxina(t0 + Duration::from_secs(90_000)), 1);
    }

    #[test]
    fn sem_serve_expired_vencida_some() {
        let c = Cache::new(CacheConfig::default());
        let t0 = Instant::now();
        c.insert_at(&q("site.com."), false, &a_answer("site.com.", 60), t0);
        assert!(c.consultar_at(&q("site.com."), false, t0 + Duration::from_secs(61)).is_none());
    }

    #[test]
    fn ttl_zero_so_fica_como_vencida_com_serve_expired() {
        let t0 = Instant::now();
        let c = Cache::new(CacheConfig { serve_expired: true, ..Default::default() });
        c.insert_at(&q("sicoob.test."), false, &a_answer("sicoob.test.", 0), t0);
        assert!(c.get_at(&q("sicoob.test."), false, t0).is_none());
        assert!(matches!(c.consultar_at(&q("sicoob.test."), false, t0), Some(Achado::Vencido(_))));
        let sem = Cache::new(CacheConfig::default());
        sem.insert_at(&q("sicoob.test."), false, &a_answer("sicoob.test.", 0), t0);
        assert!(sem.consultar_at(&q("sicoob.test."), false, t0).is_none());
    }

    #[test]
    fn prefetch_avisa_uma_vez_no_fim_do_ttl() {
        let c = Cache::new(CacheConfig { prefetch: true, ..Default::default() });
        let t0 = Instant::now();
        c.insert_at(&q("p.com."), false, &a_answer("p.com.", 100), t0);
        let pf = |s: u64| match c.consultar_at(&q("p.com."), false, t0 + Duration::from_secs(s)) {
            Some(Achado::Valido { prefetch, .. }) => prefetch,
            _ => panic!(),
        };
        assert!(!pf(50));
        assert!(pf(95));
        assert!(!pf(96), "só pede uma vez");
        c.insert_at(&q("p.com."), false, &a_answer("p.com.", 100), t0 + Duration::from_secs(96));
        assert!(pf(96 + 95), "depois de renovar, pode pedir de novo");
    }

    #[test]
    fn nao_guarda_servfail_e_respeita_limite() {
        let c = Cache::new(CacheConfig { max_entries: 2, ..Default::default() });
        c.insert(&q("x.com."), false, &Answer::servfail());
        assert!(c.is_empty());
        for n in ["a.com.", "b.com.", "c.com."] {
            c.insert(&q(n), false, &a_answer(n, 300));
        }
        assert_eq!(c.len(), 2);
        assert!(c.get(&q("a.com."), false).is_none());
    }
}
