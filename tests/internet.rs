//! Resolução de verdade, pela internet (não roda no `cargo test` comum: `cargo test --test internet -- --ignored`).
//! Casos que davam SERVFAIL nas TV box e o Unbound/1.1.1.1 respondem, e os que precisam continuar barrados.
use hickory_proto::op::{Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use revolution_dns::upstream::{RecursorOptions, RecursorUpstream, Upstream, ROOT_HINTS};

fn upstream() -> RecursorUpstream {
    let opts = RecursorOptions {
        roots: ROOT_HINTS.iter().map(|x| x.parse().unwrap()).collect(),
        dnssec_validate: true,
        case_randomization: false,
        deny_servers: vec![],
        record_cache_size: 20000,
        qname_estrita: false,
        // sem a lista da Tencent: a prova pela cadeia de DS precisa bastar sozinha
        dominios_inseguros: vec![],
        limite_recursao: 64,
    };
    RecursorUpstream::com_ipv6(opts, false).unwrap()
}

async fn rcode(u: &RecursorUpstream, nome: &str, tipo: RecordType) -> ResponseCode {
    u.resolve(Query::query(Name::from_ascii(nome).unwrap(), tipo), true).await.rcode
}

#[tokio::test]
#[ignore]
async fn zonas_sem_dnssec_com_servidores_fora_do_padrao() {
    let u = upstream();
    for (nome, tipo) in [
        // Tencent: NS do próprio domínio não responde e NXDOMAIN em sched.ovscdns.com (que tem nomes abaixo)
        ("f09vg2rt.ovslegodl.sched.ovscdns.com.", RecordType::AAAA),
        ("f09vg2rt.ovslegodl.sched.ovscdns.com.", RecordType::A),
        ("tiktok.freeflow.sched.ovscdns.net.", RecordType::AAAA),
        ("txv2-br-cdn.kwai.net.ovslegovideo.sched.apdcdn.com.", RecordType::AAAA),
        ("js-1251981983.file.myqcloud.com.", RecordType::AAAA),
        // CNAME numa zona cujo NS não responde, para outra zona
        ("fj.cortahewt.com.", RecordType::A),
        ("fj.cortahewt.com.", RecordType::AAAA),
        ("zagreb-stable-us-east1.pumpkin.uverse.iponweb.net.", RecordType::HTTPS),
    ] {
        assert_eq!(rcode(&u, nome, tipo).await, ResponseCode::NoError, "{nome} {tipo}");
    }
    assert_eq!(rcode(&u, "naoexiste-xyz123.cortahewt.com.", RecordType::A).await, ResponseCode::NXDomain);
}

#[tokio::test]
#[ignore]
async fn dnssec_quebrado_continua_servfail() {
    let u = upstream();
    for nome in ["dnssec-failed.org.", "www.dnssec-failed.org.", "rhybar.cz."] {
        assert_eq!(rcode(&u, nome, RecordType::A).await, ResponseCode::ServFail, "{nome}");
    }
    // assinados continuam validados
    let r = u.resolve(Query::query(Name::from_ascii("www.isc.org.").unwrap(), RecordType::A), true).await;
    assert_eq!(r.rcode, ResponseCode::NoError);
    assert!(r.answers.iter().all(|x| x.proof == hickory_proto::dnssec::Proof::Secure));
}
