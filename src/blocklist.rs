//! Lista de bloqueio de domínios (por exemplo, ordens judiciais ou da Anatel).
//! Um domínio bloqueado também bloqueia todos os seus subdomínios.

use hickory_proto::rr::Name;
use std::collections::HashSet;
use std::str::FromStr;

#[derive(Debug, Default, Clone)]
pub struct Blocklist {
    domains: HashSet<String>,
}

impl Blocklist {
    pub fn new<I: IntoIterator<Item = S>, S: AsRef<str>>(domains: I) -> Self {
        let domains = domains
            .into_iter()
            .map(|d| normalize(d.as_ref()))
            .filter(|d| !d.is_empty())
            .collect();
        Self { domains }
    }

    /// Lê um arquivo com um domínio por linha; linhas vazias e com `#` são ignoradas.
    pub fn from_file(path: &str) -> std::io::Result<Self> {
        let text = std::fs::read_to_string(path)?;
        Ok(Self::new(
            text.lines()
                .map(|l| l.split('#').next().unwrap_or("").trim())
                .filter(|l| !l.is_empty()),
        ))
    }

    pub fn len(&self) -> usize {
        self.domains.len()
    }

    pub fn is_empty(&self) -> bool {
        self.domains.is_empty()
    }

    pub fn is_blocked(&self, name: &Name) -> bool {
        if self.domains.is_empty() {
            return false;
        }
        let mut n = normalize(&name.to_ascii());
        loop {
            if self.domains.contains(&n) {
                return true;
            }
            match n.find('.') {
                Some(i) => n = n[i + 1..].to_string(),
                None => return false,
            }
        }
    }
}

fn normalize(d: &str) -> String {
    let d = d.trim().trim_end_matches('.').to_ascii_lowercase();
    // Aceita nomes com acento e converte para a forma IDNA (xn--).
    match Name::from_str(&d) {
        Ok(n) => n.to_ascii().trim_end_matches('.').to_ascii_lowercase(),
        Err(_) => d,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bloqueia_dominio_e_subdominios() {
        let b = Blocklist::new(["Exemplo-Bloqueado.com", "ruim.net."]);
        let n = |s: &str| Name::from_str(s).unwrap();
        assert!(b.is_blocked(&n("exemplo-bloqueado.com.")));
        assert!(b.is_blocked(&n("www.EXEMPLO-bloqueado.com.")));
        assert!(b.is_blocked(&n("a.b.ruim.net.")));
        assert!(!b.is_blocked(&n("naoexemplo-bloqueado.com.")));
        assert!(!b.is_blocked(&n("com.")));
    }
}
