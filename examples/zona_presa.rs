//! Reproduz a falha presa (nflxso.net em 21/12, cdngslb.com em 22/12/2026): os servidores da zona ficam dentro dela, o NS
//! guardado é o da própria zona (sem endereços) e a lista de servidores da zona saiu da memória. Precisa de internet.
//!   cargo run --example zona_presa
use hickory_proto::{op::Query, rr::{Name, RecordType}};
use hickory_resolver::recursor::{DnssecPolicy, Recursor, RecursorOptions};
use std::{str::FromStr, time::Instant};

#[tokio::main]
async fn main() {
    let raizes = ["198.41.0.4", "199.9.14.201", "192.33.4.12"].map(|x| x.parse().unwrap());
    let mut o = RecursorOptions::default();
    o.ns_cache_size = 2;
    o.deny_server.push("::/0".parse().unwrap());
    let r = Recursor::new(&raizes, DnssecPolicy::SecurityUnaware, None, o, hickory_resolver::net::runtime::TokioRuntimeProvider::new()).unwrap();
    let mut falhas = 0;
    for (zona, nome) in [("cdngslb.com.", "cdn.dootchi.ai.w.cdngslb.com."), ("nflxso.net.", "occ-0-1234-123.1.nflxso.net."), ("calldorado.com.", "traffic.calldorado.com.")] {
        for (n, t) in [(nome, RecordType::A), (zona, RecordType::NS), ("example.org.", RecordType::A), ("nic.br.", RecordType::A), (zona, RecordType::SOA), (nome, RecordType::AAAA), (nome, RecordType::A)] {
            let x = r.resolve(Query::query(Name::from_str(n).unwrap(), t), Instant::now(), false).await;
            let ok = match &x { Ok(_) => true, Err(e) => e.is_no_records_found() || e.is_nx_domain() };
            falhas += !ok as u32;
            println!("{n} {t}: {}", match x { Ok(m) => format!("ok, {} resposta(s)", m.answers.len()), Err(e) => format!("{e}") });
        }
    }
    // duas zonas que dependem uma da outra: cada uma com um servidor dentro dela e outro na vizinha
    for (n, t) in [("globalcdn.co.", RecordType::NS), ("globalcdn.media.", RecordType::NS), ("example.org.", RecordType::A), ("nic.br.", RecordType::A), ("globalcdn.co.", RecordType::SOA), ("example.org.", RecordType::AAAA), ("nic.br.", RecordType::AAAA), ("globalcdn.media.", RecordType::SOA)] {
        let x = r.resolve(Query::query(Name::from_str(n).unwrap(), t), Instant::now(), false).await;
        let ok = match &x { Ok(_) => true, Err(e) => e.is_no_records_found() || e.is_nx_domain() };
        falhas += !ok as u32;
        println!("{n} {t}: {}", match x { Ok(m) => format!("ok, {} resposta(s)", m.answers.len()), Err(e) => format!("{e}") });
    }
    println!("{}", if falhas == 0 { "tudo certo".into() } else { format!("{falhas} falha(s)") });
    std::process::exit((falhas > 0) as i32);
}
