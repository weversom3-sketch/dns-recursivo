//! Cache de respostas próprio, na frente do recursor.
//! Guarda respostas positivas e negativas (NXDOMAIN e NODATA) até o TTL vencer,
//! com limite de entradas (descarta as menos usadas) e TTL mínimo/máximo.

use crate::upstream::Answer;
use hickory_proto::op::{Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Record, RecordType};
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
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            max_entries: 200_000,
            min_ttl: Duration::from_secs(0),
            max_ttl: Duration::from_secs(86_400),
            negative_max_ttl: Duration::from_secs(300),
        }
    }
}

#[derive(Hash, PartialEq, Eq, Clone, Debug)]
struct Key {
    name: String,
    rtype: RecordType,
    class: DNSClass,
    dnssec_ok: bool,
}

struct Entry {
    answer: Answer,
    stored_at: Instant,
    expires_at: Instant,
}

pub struct Cache {
    cfg: CacheConfig,
    inner: Mutex<LruCache<Key, Entry>>,
}

impl Cache {
    pub fn new(cfg: CacheConfig) -> Self {
        let cap = NonZeroUsize::new(cfg.max_entries.max(1)).unwrap();
        Self { cfg, inner: Mutex::new(LruCache::new(cap)) }
    }

    fn key(q: &Query, dnssec_ok: bool) -> Key {
        Key {
            name: q.name().to_ascii().to_ascii_lowercase(),
            rtype: q.query_type(),
            class: q.query_class(),
            dnssec_ok,
        }
    }

    pub fn len(&self) -> usize {
        self.inner.lock().unwrap().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Devolve a resposta guardada com os TTLs já descontados do tempo em cache.
    pub fn get(&self, q: &Query, dnssec_ok: bool) -> Option<Answer> {
        self.get_at(q, dnssec_ok, Instant::now())
    }

    pub fn get_at(&self, q: &Query, dnssec_ok: bool, now: Instant) -> Option<Answer> {
        let key = Self::key(q, dnssec_ok);
        let mut inner = self.inner.lock().unwrap();
        let entry = inner.get(&key)?;
        if now >= entry.expires_at {
            inner.pop(&key);
            return None;
        }
        let elapsed = now.duration_since(entry.stored_at).as_secs() as u32;
        let mut a = entry.answer.clone();
        a.answers.iter_mut().chain(a.authority.iter_mut()).for_each(|r| age(r, elapsed));
        a.ttl = entry.expires_at - now;
        Some(a)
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
        let entry = Entry { answer: stored, stored_at: now, expires_at: now + ttl };
        self.inner.lock().unwrap().put(Self::key(q, dnssec_ok), entry);
    }
}

fn age(r: &mut Record, elapsed: u32) {
    r.ttl = r.ttl.saturating_sub(elapsed);
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::rr::{Name, RData, rdata::A};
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
