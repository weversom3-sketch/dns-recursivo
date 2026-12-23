//! Controle de quem pode consultar o resolvedor.
//! Um resolvedor aberto é usado em ataques de amplificação, então só as
//! redes listadas recebem resposta; as demais recebem REFUSED.

use ipnet::IpNet;
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub struct Acl {
    allow: Vec<IpNet>,
}

impl Acl {
    pub fn new(allow: Vec<IpNet>) -> Self {
        Self { allow }
    }

    pub fn parse(list: &[String]) -> Result<Self, String> {
        let mut allow = Vec::with_capacity(list.len());
        for s in list {
            let net: IpNet = s
                .parse()
                .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| format!("faixa de IP inválida na ACL: {s}"))?;
            allow.push(net);
        }
        Ok(Self::new(allow))
    }

    pub fn len(&self) -> usize {
        self.allow.len()
    }

    pub fn is_empty(&self) -> bool {
        self.allow.is_empty()
    }

    pub fn is_allowed(&self, ip: IpAddr) -> bool {
        // IPv4 mapeado em IPv6 (::ffff:a.b.c.d) é tratado como IPv4.
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
            v4 => v4,
        };
        self.allow.iter().any(|n| n.contains(&ip))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn permite_so_as_redes_listadas() {
        let acl = Acl::parse(&["100.64.0.0/10".into(), "2804:abcd::/32".into(), "10.0.0.1".into()]).unwrap();
        assert!(acl.is_allowed("100.64.1.2".parse().unwrap()));
        assert!(acl.is_allowed("100.127.255.255".parse().unwrap()));
        assert!(!acl.is_allowed("100.128.0.1".parse().unwrap()));
        assert!(acl.is_allowed("2804:abcd:1::5".parse().unwrap()));
        assert!(!acl.is_allowed("2804:abce::5".parse().unwrap()));
        assert!(acl.is_allowed("10.0.0.1".parse().unwrap()));
        assert!(!acl.is_allowed("10.0.0.2".parse().unwrap()));
        assert!(!acl.is_allowed("8.8.8.8".parse().unwrap()));
    }

    #[test]
    fn ipv4_mapeado_em_ipv6() {
        let acl = Acl::parse(&["192.0.2.0/24".into()]).unwrap();
        assert!(acl.is_allowed("::ffff:192.0.2.10".parse().unwrap()));
    }

    #[test]
    fn rejeita_faixa_invalida() {
        assert!(Acl::parse(&["300.1.1.0/24".into()]).is_err());
    }
}
