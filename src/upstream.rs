//! O que o servidor espera de quem resolve (o motor, ou um falso nos testes), a lista das raízes e a conferência do IPv6.

use async_trait::async_trait;
use hickory_proto::op::{Query, ResponseCode};
use hickory_proto::rr::Record;
use std::net::IpAddr;
use std::time::Duration;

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
