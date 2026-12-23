//! Arquivo de configuração (TOML). Veja `config.example.toml`.

use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Endereços onde o DNS escuta (UDP e TCP), ex.: ["0.0.0.0:53", "[::]:53"].
    #[serde(default)]
    pub listen: Vec<String>,
    /// Escuta nesta porta em cada IP da máquina, um a um, e responde pelo mesmo IP
    /// em que recebeu (como o `interface-automatic` do Unbound). IPs novos entram sozinhos.
    pub listen_automatic: Option<u16>,
    /// Endereço HTTP das estatísticas. Sem este campo, fica desligado.
    pub stats_listen: Option<String>,
    pub acl: AclConfig,
    #[serde(default)]
    pub cache: CacheSection,
    #[serde(default)]
    pub recursor: RecursorSection,
    #[serde(default)]
    pub blocklist: BlocklistSection,
    #[serde(default)]
    pub limits: LimitsSection,
    #[serde(default)]
    pub respostas: RespostasSection,
    /// Cópia das respostas para um leitor dnstap (como o `dnstap` do Unbound).
    pub dnstap: Option<DnstapSection>,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RespostasSection {
    /// Sem seção de autoridade nas respostas positivas (minimal-responses).
    pub minimas: bool,
    /// Gira a ordem dos IPs a cada resposta (rrset-roundrobin).
    pub rodizio: bool,
}

impl Default for RespostasSection {
    fn default() -> Self {
        Self { minimas: true, rodizio: true }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnstapSection {
    /// Socket Unix do leitor (dnstap-socket-path).
    pub socket: String,
    /// Nome enviado junto (dnstap-send-identity). Sem este campo, não envia.
    pub identidade: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AclConfig {
    /// Redes que podem consultar (blocos dos clientes do provedor).
    pub allow: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CacheSection {
    pub max_entries: usize,
    pub min_ttl: u64,
    pub max_ttl: u64,
    pub negative_max_ttl: u64,
    /// serve-expired do Unbound.
    pub serve_expired: bool,
    pub serve_expired_ttl: u64,
    pub serve_expired_reply_ttl: u32,
    /// Milissegundos esperando a resposta nova antes de entregar a vencida.
    pub serve_expired_client_timeout_ms: u64,
    /// prefetch do Unbound.
    pub prefetch: bool,
}

impl Default for CacheSection {
    fn default() -> Self {
        Self {
            max_entries: 200_000,
            min_ttl: 0,
            max_ttl: 86_400,
            negative_max_ttl: 300,
            serve_expired: false,
            serve_expired_ttl: 86_400,
            serve_expired_reply_ttl: 30,
            serve_expired_client_timeout_ms: 1800,
            prefetch: false,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RecursorSection {
    /// Quem resolve: "hickory" (a biblioteca) ou "proprio" (src/motor, em teste).
    pub motor: String,
    /// Valida DNSSEC (respostas forjadas viram SERVFAIL).
    pub dnssec: bool,
    /// Varia maiúsculas/minúsculas nas consultas de saída (0x20), dificulta envenenamento.
    pub case_randomization: bool,
    /// Servidores raiz; vazio usa a lista embutida.
    pub roots: Vec<String>,
    /// Redes que o recursor nunca consulta (as privadas já são bloqueadas).
    pub deny_servers: Vec<String>,
    /// Respostas guardadas dentro do recursor. Com DNSSEC são dois caches desse tamanho.
    pub record_cache_size: usize,
    /// IPv6 para falar com os servidores lá fora: "auto" (confere sozinho), "sim" ou "nao".
    pub ipv6: String,
    /// true: desiste quando um pedaço do nome responde NXDOMAIN (RFC 8020 estrita).
    /// false, o padrão, como o Unbound: tenta o nome completo (há servidores que erram nisso).
    pub qname_estrita: bool,
    /// Domínios tratados como sem DNSSEC, como o domain-insecure do Unbound. Para domínios
    /// não assinados cujo servidor responde fora do padrão e a validação erra (ex.: ovscdns.com).
    pub dominios_inseguros: Vec<String>,
    /// Máximo de etapas para resolver um nome (cada apelido CNAME e cada pedaço do nome contam).
    /// O padrão da biblioteca (24) não basta para cadeias longas como a do SharePoint
    /// (5 apelidos em 3 zonas, nomes de até 11 partes): dava SERVFAIL "recursion depth exceeded".
    pub limite_recursao: u8,
}

impl Default for RecursorSection {
    fn default() -> Self {
        Self {
            motor: "hickory".into(),
            dnssec: true,
            case_randomization: false,
            roots: vec![],
            deny_servers: vec![],
            record_cache_size: 50_000,
            ipv6: "auto".into(),
            qname_estrita: false,
            dominios_inseguros: vec![],
            limite_recursao: 64,
        }
    }
}

#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct BlocklistSection {
    /// Arquivo com um domínio por linha.
    pub file: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsSection {
    pub resolve_timeout_secs: u64,
    pub tcp_idle_timeout_secs: u64,
    pub max_tcp_connections: usize,
    pub max_inflight_udp: usize,
}

impl Default for LimitsSection {
    fn default() -> Self {
        Self { resolve_timeout_secs: 10, tcp_idle_timeout_secs: 10, max_tcp_connections: 1024, max_inflight_udp: 10_000 }
    }
}

impl Config {
    pub fn from_file(path: &str) -> Result<Self, String> {
        let text = std::fs::read_to_string(path).map_err(|e| format!("não consegui ler {path}: {e}"))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Self, String> {
        let c: Self = toml::from_str(text).map_err(|e| format!("configuração inválida: {e}"))?;
        if c.listen.is_empty() && c.listen_automatic.is_none() {
            return Err("configuração inválida: defina `listen` ou `listen_automatic`".into());
        }
        Ok(c)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn exemplo_e_valido() {
        let c = super::Config::parse(include_str!("../config.example.toml")).unwrap();
        assert!(!c.acl.allow.is_empty());
        assert!(c.recursor.dnssec);
    }

    #[test]
    fn config_lado_a_lado_e_valida() {
        let c = super::Config::parse(include_str!("../deploy/config.lado-a-lado.toml")).unwrap();
        assert!(c.listen.iter().all(|l| l.ends_with(":5300")));
        assert_eq!(c.stats_listen.as_deref(), Some("127.0.0.1:9153"));
    }

    #[test]
    fn configs_da_tvbox_sao_validas() {
        let t = super::Config::parse(include_str!("../deploy/config.tvbox.toml")).unwrap();
        assert!(t.listen.iter().all(|l| l.ends_with(":53")));
        let a = super::Config::parse(include_str!("../deploy/config.android.toml")).unwrap();
        assert_eq!(a.listen, vec!["0.0.0.0:5300".to_string()]);
        assert!(a.blocklist.file.is_none());
    }

    #[test]
    fn recursor_padroes_e_opcoes_novas() {
        let c = super::Config::parse("listen = [\"127.0.0.1:53\"]\n[acl]\nallow = [\"127.0.0.0/8\"]").unwrap();
        assert_eq!(c.recursor.ipv6, "auto");
        assert!(!c.recursor.qname_estrita);
        assert_eq!(c.recursor.record_cache_size, 50_000);
        assert!(c.recursor.dominios_inseguros.is_empty());
        assert_eq!(c.recursor.limite_recursao, 64);
        let t = super::Config::parse(include_str!("../deploy/config.tvbox.toml")).unwrap();
        assert_eq!(t.recursor.dominios_inseguros, ["ovscdns.com", "ovscdns.net", "dnsv1.com", "dnsv1.com.cn", "apdcdn.com", "myqcloud.com"].map(String::from).to_vec());
    }
}
