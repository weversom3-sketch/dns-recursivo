//! Teste de carga local: sobe o servidor com um resolvedor falso (sem rede)
//! e dispara consultas UDP de vários clientes ao mesmo tempo.
//! Uso: cargo run --release --example carga -- [clientes] [consultas_por_cliente] [nomes_distintos]

#[cfg(target_pointer_width = "64")]
#[global_allocator]
static GLOBAL: mimalloc::MiMalloc = mimalloc::MiMalloc;

use async_trait::async_trait;
use revolution_dns::{acl::Acl, blocklist::Blocklist, cache::{Cache, CacheConfig}, metrics::Metrics};
use revolution_dns::server::{serve_udp, Limits, Resolver};
use revolution_dns::upstream::{Answer, Upstream};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{rdata::A, Name, RData, Record, RecordType};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;

struct Falso;
#[async_trait]
impl Upstream for Falso {
    async fn resolve(&self, q: Query, _: bool) -> Answer {
        tokio::time::sleep(Duration::from_millis(20)).await; // simula a ida à internet
        let r = Record::from_rdata(q.name().clone(), 300, RData::A(A::new(192, 0, 2, 1)));
        Answer { rcode: ResponseCode::NoError, answers: vec![r], authority: vec![], ttl: Duration::from_secs(300) }
    }
}

#[tokio::main]
async fn main() {
    let a: Vec<usize> = std::env::args().skip(1).map(|s| s.parse().unwrap()).collect();
    let (clientes, por_cliente, nomes) = (*a.first().unwrap_or(&50), *a.get(1).unwrap_or(&2000), *a.get(2).unwrap_or(&5000));
    let metrics = Arc::new(Metrics::default());
    let res = Arc::new(Resolver::new(
        Acl::parse(&["127.0.0.0/8".into()]).unwrap(),
        Blocklist::default(),
        Cache::new(CacheConfig::default()),
        Arc::new(Falso),
        metrics.clone(),
        Limits::default(),
    ));
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    tokio::spawn(serve_udp(Arc::new(sock), res));

    // 1) aquece o cache com todos os nomes
    rodada(addr, clientes, nomes, nomes, 1).await;
    let hits0 = metrics.cache_hits.load(std::sync::atomic::Ordering::Relaxed);
    // 2) mede: cada cliente mantém até 16 consultas em voo
    let t0 = Instant::now();
    let (mut lat, perdidas) = rodada(addr, clientes, por_cliente, nomes, 16).await;
    let dur = t0.elapsed();
    lat.sort();
    let p = |q: f64| lat[((lat.len() as f64 * q) as usize).min(lat.len() - 1)];
    println!("consultas: {} em {:.2?} ({:.0} por segundo), sem resposta: {perdidas}", lat.len(), dur, lat.len() as f64 / dur.as_secs_f64());
    println!("latência p50 {:?}  p99 {:?}  máx {:?}", p(0.5), p(0.99), lat.last().unwrap());
    let hits = metrics.cache_hits.load(std::sync::atomic::Ordering::Relaxed) - hits0;
    println!("respostas vindas do cache na medição: {hits}");
}

async fn rodada(addr: std::net::SocketAddr, clientes: usize, por_cliente: usize, nomes: usize, janela: usize) -> (Vec<Duration>, usize) {
    let mut tarefas = Vec::new();
    for c in 0..clientes {
        tarefas.push(tokio::spawn(async move {
            let s = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let mut buf = [0u8; 1500];
            let mut lat = Vec::with_capacity(por_cliente);
            let mut perdidas = 0;
            let mut enviados = std::collections::HashMap::new();
            let mut i = 0;
            while i < por_cliente || !enviados.is_empty() {
                while i < por_cliente && enviados.len() < janela {
                    let n = (c * por_cliente + i) % nomes;
                    let mut m = Message::new(i as u16, MessageType::Query, OpCode::Query);
                    m.metadata.recursion_desired = true;
                    m.add_query(Query::query(Name::from_str(&format!("host{n}.exemplo.com.")).unwrap(), RecordType::A));
                    s.send_to(&m.to_vec().unwrap(), addr).await.unwrap();
                    enviados.insert(i as u16, Instant::now());
                    i += 1;
                }
                match tokio::time::timeout(Duration::from_secs(2), s.recv_from(&mut buf)).await {
                    Ok(Ok((n, _))) => {
                        let id = Message::from_vec(&buf[..n]).unwrap().metadata.id;
                        if let Some(t) = enviados.remove(&id) {
                            lat.push(t.elapsed());
                        }
                    }
                    _ => {
                        perdidas += enviados.len();
                        enviados.clear();
                    }
                }
            }
            (lat, perdidas)
        }));
    }
    let mut lat = Vec::new();
    let mut perdidas = 0;
    for t in tarefas {
        let (l, p) = t.await.unwrap();
        lat.extend(l);
        perdidas += p;
    }
    (lat, perdidas)
}
