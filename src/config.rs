//! Arquivo de configuração (TOML). Veja `config.example.toml`.

use serde::Deserialize;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Endereços onde o DNS escuta (UDP e TCP), ex.: ["0.0.0.0:53", "[::]:53"].
    pub listen: Vec<String>,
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
}

impl Default for CacheSection {
    fn default() -> Self {
        Self { max_entries: 200_000, min_ttl: 0, max_ttl: 86_400, negative_max_ttl: 300 }
    }
}

#[derive(Debug, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RecursorSection {
    /// Valida DNSSEC (respostas forjadas viram SERVFAIL).
    pub dnssec: bool,
    /// Varia maiúsculas/minúsculas nas consultas de saída (0x20), dificulta envenenamento.
    pub case_randomization: bool,
    /// Servidores raiz; vazio usa a lista embutida.
    pub roots: Vec<String>,
    /// Redes que o recursor nunca consulta (as privadas já são bloqueadas).
    pub deny_servers: Vec<String>,
    pub record_cache_size: usize,
}

impl Default for RecursorSection {
    fn default() -> Self {
        Self { dnssec: true, case_randomization: false, roots: vec![], deny_servers: vec![], record_cache_size: 1_048_576 }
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
        toml::from_str(text).map_err(|e| format!("configuração inválida: {e}"))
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
}
