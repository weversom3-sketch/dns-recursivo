//! Quem resolve de fato: o recursor do Hickory (que parte dos servidores raiz)
//! ou, nos testes, um resolvedor falso.

use async_trait::async_trait;
use hickory_net::runtime::TokioRuntimeProvider;
use hickory_proto::op::{Query, ResponseCode};
use hickory_proto::rr::Record;
use hickory_resolver::recursor::{DnssecConfig, DnssecPolicy, Recursor, RecursorOptions as HickoryOptions};
use ipnet::IpNet;
use std::net::IpAddr;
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

pub struct RecursorOptions {
    pub roots: Vec<IpAddr>,
    pub dnssec_validate: bool,
    pub case_randomization: bool,
    /// Redes que o recursor nunca deve consultar (além das privadas, que já ficam de fora).
    pub deny_servers: Vec<IpNet>,
    pub record_cache_size: usize,
}

pub struct RecursorUpstream {
    recursor: Recursor<TokioRuntimeProvider>,
}

impl RecursorUpstream {
    pub fn new(opts: RecursorOptions) -> Result<Self, String> {
        let policy = if opts.dnssec_validate {
            // Âncora de confiança embutida (chave da raiz da IANA).
            DnssecPolicy::ValidateWithStaticKey(DnssecConfig::default())
        } else {
            DnssecPolicy::SecurityUnaware
        };
        let mut options = HickoryOptions {
            case_randomization: opts.case_randomization,
            response_cache_size: opts.record_cache_size as u64,
            ..HickoryOptions::default()
        };
        // Mantém a lista recomendada (redes privadas etc.) e acrescenta as do provedor.
        options.deny_server.extend(opts.deny_servers);
        let recursor = Recursor::new(&opts.roots, policy, None, options, TokioRuntimeProvider::new())
            .map_err(|e| format!("erro ao criar o recursor: {e}"))?;
        Ok(Self { recursor })
    }

    pub fn is_validating(&self) -> bool {
        self.recursor.is_validating()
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
        match self.recursor.resolve(query.clone(), Instant::now(), dnssec_ok).await {
            Ok(msg) if algum_bogus(&msg.answers) => {
                // Como o Unbound: assinatura DNSSEC quebrada vira SERVFAIL, nunca resposta.
                tracing::debug!(name = %query.name(), "DNSSEC inválido (bogus), respondendo SERVFAIL");
                Answer::servfail()
            }
            Ok(msg) => {
                let rcode = msg.metadata.response_code;
                let ttl = msg
                    .answers
                    .iter()
                    .map(|r| r.ttl)
                    .min()
                    .unwrap_or(NEGATIVE_TTL_SEM_SOA);
                Answer {
                    rcode,
                    answers: msg.answers,
                    // Na autoridade, registro inválido só sai da resposta (o Unbound também limpa).
                    authority: msg.authorities.into_iter().filter(|r| r.proof != hickory_proto::dnssec::Proof::Bogus).collect(),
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
            Err(e) => {
                tracing::debug!(%e, name = %query.name(), "falha na resolução");
                Answer::servfail()
            }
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

    #[test]
    fn resposta_com_registro_bogus_e_detectada() {
        assert!(!algum_bogus(&[registro(Proof::Secure), registro(Proof::Insecure)]));
        assert!(!algum_bogus(&[registro(Proof::Indeterminate)]));
        assert!(algum_bogus(&[registro(Proof::Secure), registro(Proof::Bogus)]));
        assert!(!algum_bogus(&[]));
    }
}
