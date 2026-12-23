//! Contadores do resolvedor. Opcional: só ficam expostos por HTTP quando
//! `stats_listen` está configurado (desligado por padrão).
//! GET /stats   -> JSON
//! GET /metrics -> formato texto (compatível com Prometheus)
//! GET /unbound -> mesmo formato do `unbound-control stats_noreset`
//! GET /health  -> "ok"

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Limites das faixas de latência, em milissegundos.
pub const LATENCY_BUCKETS_MS: [u64; 8] = [1, 5, 10, 25, 50, 100, 500, 2000];

/// Tipos de consulta contados um a um (os demais vão para "other").
pub const QUERY_TYPES: [&str; 11] = ["A", "AAAA", "PTR", "MX", "TXT", "CNAME", "NS", "SOA", "SRV", "HTTPS", "DS"];

pub struct Metrics {
    pub started: Instant,
    pub queries_ipv6: AtomicU64,
    pub edns_present: AtomicU64,
    pub edns_do: AtomicU64,
    pub nodata: AtomicU64,
    pub query_types: [AtomicU64; 11],
    pub query_type_other: AtomicU64,
    pub recursion_sum_us: AtomicU64,
    pub recursion_count: AtomicU64,
    pub inflight: AtomicU64,
    pub prefetches: AtomicU64,
    pub served_expired: AtomicU64,
    pub dnstap_enviadas: AtomicU64,
    pub dnstap_descartadas: AtomicU64,
    pub queries_udp: AtomicU64,
    pub queries_tcp: AtomicU64,
    pub refused_acl: AtomicU64,
    /// Redes liberadas e domínios bloqueados em uso, e quantas vezes foram relidos sem reiniciar (SIGHUP).
    pub redes: AtomicU64,
    pub bloqueados: AtomicU64,
    pub recargas: AtomicU64,
    pub blocked: AtomicU64,
    pub malformed: AtomicU64,
    pub cache_hits: AtomicU64,
    pub cache_misses: AtomicU64,
    pub rcode_noerror: AtomicU64,
    pub rcode_nxdomain: AtomicU64,
    pub rcode_servfail: AtomicU64,
    pub rcode_refused: AtomicU64,
    pub rcode_other: AtomicU64,
    pub truncated: AtomicU64,
    pub latency_sum_us: AtomicU64,
    pub latency_count: AtomicU64,
    pub latency_buckets: [AtomicU64; 8],
    pub cache_entries: AtomicU64,
}

impl Default for Metrics {
    fn default() -> Self {
        Self {
            started: Instant::now(),
            queries_ipv6: Default::default(),
            edns_present: Default::default(),
            edns_do: Default::default(),
            nodata: Default::default(),
            query_types: Default::default(),
            query_type_other: Default::default(),
            recursion_sum_us: Default::default(),
            recursion_count: Default::default(),
            inflight: Default::default(),
            prefetches: Default::default(),
            served_expired: Default::default(),
            dnstap_enviadas: Default::default(),
            dnstap_descartadas: Default::default(),
            queries_udp: Default::default(),
            queries_tcp: Default::default(),
            refused_acl: Default::default(),
            redes: Default::default(),
            bloqueados: Default::default(),
            recargas: Default::default(),
            blocked: Default::default(),
            malformed: Default::default(),
            cache_hits: Default::default(),
            cache_misses: Default::default(),
            rcode_noerror: Default::default(),
            rcode_nxdomain: Default::default(),
            rcode_servfail: Default::default(),
            rcode_refused: Default::default(),
            rcode_other: Default::default(),
            truncated: Default::default(),
            latency_sum_us: Default::default(),
            latency_count: Default::default(),
            latency_buckets: Default::default(),
            cache_entries: Default::default(),
        }
    }
}

impl Metrics {
    pub fn count_query_type(&self, t: &str) {
        match QUERY_TYPES.iter().position(|q| *q == t) {
            Some(i) => self.query_types[i].fetch_add(1, Relaxed),
            None => self.query_type_other.fetch_add(1, Relaxed),
        };
    }

    pub fn observe_recursion(&self, d: Duration) {
        self.recursion_sum_us.fetch_add(d.as_micros() as u64, Relaxed);
        self.recursion_count.fetch_add(1, Relaxed);
    }

    /// Mesmos nomes e formato (chave=valor) do `unbound-control stats_noreset`,
    /// para sistemas que já leem o Unbound lerem este DNS sem mudança.
    pub fn to_unbound(&self) -> String {
        let g = |a: &AtomicU64| a.load(Relaxed);
        let rec_n = g(&self.recursion_count);
        let rec_avg = if rec_n == 0 { 0.0 } else { g(&self.recursion_sum_us) as f64 / rec_n as f64 / 1e6 };
        let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs_f64();
        let up = self.started.elapsed().as_secs_f64();
        let total = g(&self.queries_udp) + g(&self.queries_tcp);
        let mut l: Vec<String> = vec![
            format!("total.num.queries={total}"),
            "total.num.queries_ip_ratelimited=0".into(),
            format!("total.num.cachehits={}", g(&self.cache_hits)),
            format!("total.num.cachemiss={}", g(&self.cache_misses)),
            format!("total.num.prefetch={}", g(&self.prefetches)),
            format!("total.num.expired={}", g(&self.served_expired)),
            format!("total.num.recursivereplies={rec_n}"),
            format!("total.requestlist.current.all={}", g(&self.inflight)),
            format!("total.recursion.time.avg={rec_avg:.6}"),
            format!("total.tcpusage={}", g(&self.queries_tcp)),
            format!("time.now={now:.6}"),
            format!("time.up={up:.6}"),
        ];
        for (i, t) in QUERY_TYPES.iter().enumerate() {
            l.push(format!("num.query.type.{t}={}", g(&self.query_types[i])));
        }
        l.push(format!("num.query.type.other={}", g(&self.query_type_other)));
        l.extend([
            format!("num.query.class.IN={total}"),
            format!("num.query.opcode.QUERY={total}"),
            format!("num.query.tcp={}", g(&self.queries_tcp)),
            format!("num.query.ipv6={}", g(&self.queries_ipv6)),
            format!("num.query.edns.present={}", g(&self.edns_present)),
            format!("num.query.edns.DO={}", g(&self.edns_do)),
            format!("num.answer.rcode.NOERROR={}", g(&self.rcode_noerror)),
            format!("num.answer.rcode.NXDOMAIN={}", g(&self.rcode_nxdomain)),
            format!("num.answer.rcode.SERVFAIL={}", g(&self.rcode_servfail)),
            format!("num.answer.rcode.REFUSED={}", g(&self.rcode_refused)),
            format!("num.answer.rcode.nodata={}", g(&self.nodata)),
            format!("unwanted.queries={}", g(&self.refused_acl)),
            format!("config.redes={}", g(&self.redes)),
            format!("config.bloqueados={}", g(&self.bloqueados)),
            format!("config.recargas={}", g(&self.recargas)),
            format!("msg.cache.count={}", g(&self.cache_entries)),
        ]);
        let mut out = l.join("\n");
        out.push('\n');
        out
    }

    pub fn observe_latency(&self, d: Duration) {
        self.latency_sum_us.fetch_add(d.as_micros() as u64, Relaxed);
        self.latency_count.fetch_add(1, Relaxed);
        let ms = d.as_millis() as u64;
        for (i, b) in LATENCY_BUCKETS_MS.iter().enumerate() {
            if ms <= *b {
                self.latency_buckets[i].fetch_add(1, Relaxed);
            }
        }
    }

    fn pairs(&self) -> Vec<(&'static str, u64)> {
        let g = |a: &AtomicU64| a.load(Relaxed);
        let count = g(&self.latency_count);
        let avg_us = if count == 0 { 0 } else { g(&self.latency_sum_us) / count };
        let hits = g(&self.cache_hits);
        let total_cache = hits + g(&self.cache_misses);
        let hit_ratio_pct = if total_cache == 0 { 0 } else { hits * 100 / total_cache };
        vec![
            ("queries_total", g(&self.queries_udp) + g(&self.queries_tcp)),
            ("queries_udp", g(&self.queries_udp)),
            ("queries_tcp", g(&self.queries_tcp)),
            ("refused_acl", g(&self.refused_acl)),
            ("blocked", g(&self.blocked)),
            ("malformed", g(&self.malformed)),
            ("cache_hits", hits),
            ("cache_misses", g(&self.cache_misses)),
            ("cache_hit_ratio_pct", hit_ratio_pct),
            ("cache_entries", g(&self.cache_entries)),
            ("rcode_noerror", g(&self.rcode_noerror)),
            ("rcode_nxdomain", g(&self.rcode_nxdomain)),
            ("rcode_servfail", g(&self.rcode_servfail)),
            ("rcode_refused", g(&self.rcode_refused)),
            ("rcode_other", g(&self.rcode_other)),
            ("truncated", g(&self.truncated)),
            ("latency_avg_us", avg_us),
            ("prefetches", g(&self.prefetches)),
            ("served_expired", g(&self.served_expired)),
            ("dnstap_sent", g(&self.dnstap_enviadas)),
            ("dnstap_dropped", g(&self.dnstap_descartadas)),
        ]
    }

    pub fn to_json(&self) -> String {
        let body: Vec<String> = self.pairs().iter().map(|(k, v)| format!("\"{k}\":{v}")).collect();
        format!("{{{}}}", body.join(","))
    }

    pub fn to_prometheus(&self) -> String {
        let mut out = String::new();
        for (k, v) in self.pairs() {
            out.push_str(&format!("revdns_{k} {v}\n"));
        }
        for (i, b) in LATENCY_BUCKETS_MS.iter().enumerate() {
            out.push_str(&format!(
                "revdns_latency_ms_bucket{{le=\"{b}\"}} {}\n",
                self.latency_buckets[i].load(Relaxed)
            ));
        }
        out.push_str(&format!("revdns_latency_ms_bucket{{le=\"+Inf\"}} {}\n", self.latency_count.load(Relaxed)));
        out
    }
}

/// Servidor HTTP mínimo só para leitura das métricas. Deixe-o ouvindo em
/// 127.0.0.1 ou na rede de gerência, nunca aberto para a internet.
pub async fn serve(listener: TcpListener, metrics: Arc<Metrics>) {
    loop {
        let Ok((mut sock, _)) = listener.accept().await else { continue };
        let m = metrics.clone();
        tokio::spawn(async move {
            let mut buf = [0u8; 1024];
            let n = match tokio::time::timeout(Duration::from_secs(5), sock.read(&mut buf)).await {
                Ok(Ok(n)) => n,
                _ => return,
            };
            let req = String::from_utf8_lossy(&buf[..n]);
            let path = req.split_whitespace().nth(1).unwrap_or("/");
            let (status, ctype, body) = match path {
                "/stats" => ("200 OK", "application/json", m.to_json()),
                "/metrics" => ("200 OK", "text/plain; version=0.0.4", m.to_prometheus()),
                "/unbound" => ("200 OK", "text/plain", m.to_unbound()),
                "/health" => ("200 OK", "text/plain", "ok\n".to_string()),
                _ => ("404 Not Found", "text/plain", "not found\n".to_string()),
            };
            let resp = format!(
                "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = sock.write_all(resp.as_bytes()).await;
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_e_prometheus() {
        let m = Metrics::default();
        m.queries_udp.fetch_add(3, Relaxed);
        m.cache_hits.fetch_add(1, Relaxed);
        m.cache_misses.fetch_add(3, Relaxed);
        m.observe_latency(Duration::from_millis(7));
        let j = m.to_json();
        assert!(j.contains("\"queries_total\":3"));
        assert!(j.contains("\"cache_hit_ratio_pct\":25"));
        let p = m.to_prometheus();
        assert!(p.contains("revdns_latency_ms_bucket{le=\"5\"} 0"));
        assert!(p.contains("revdns_latency_ms_bucket{le=\"10\"} 1"));
    }

    #[test]
    fn formato_unbound() {
        let m = Metrics::default();
        m.queries_udp.fetch_add(10, Relaxed);
        m.cache_hits.fetch_add(7, Relaxed);
        m.count_query_type("AAAA");
        m.count_query_type("NAPTR");
        m.observe_recursion(Duration::from_millis(30));
        let u = m.to_unbound();
        assert!(u.contains("total.num.queries=10\n"));
        assert!(u.contains("total.num.cachehits=7\n"));
        assert!(u.contains("num.query.type.AAAA=1\n"));
        assert!(u.contains("num.query.type.other=1\n"));
        assert!(u.contains("total.recursion.time.avg=0.030000\n"));
        assert!(u.lines().all(|l| l.split_once('=').is_some()));
    }
}
