//! DNSSEC sem rede: conferir assinaturas e as provas de que algo não existe (NSEC e NSEC3). A conta em si é da biblioteca (ring).
use hickory_proto::dnssec::rdata::{DNSKEY, DNSSECRData, NSEC3, RRSIG};
use hickory_proto::dnssec::{PublicKey, Verifier};
use hickory_proto::rr::{DNSClass, Name, RData, Record, RecordType, RecordTypeSet};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

/// Folga de relógio, como a do Unbound: 10% da validade da assinatura, entre 1 hora e 1 dia.
fn folga(de: u32, ate: u32) -> u32 { (ate.wrapping_sub(de) / 10).clamp(3600, 86_400) }
/// NSEC3 com mais voltas que isto vale como sem assinatura (RFC 9276; o mesmo limite do Unbound).
pub const MAX_VOLTAS: u16 = 150;
/// Contas de assinatura por pedido: um domínio malicioso não pode ocupar o processador (KeyTrap).
pub const MAX_CONTAS: u32 = 120;

pub fn assinatura(r: &Record) -> Option<&RRSIG> { match &r.data { RData::DNSSEC(DNSSECRData::RRSIG(s)) => Some(s), _ => None } }
pub fn chave(r: &Record) -> Option<&DNSKEY> { match &r.data { RData::DNSSEC(DNSSECRData::DNSKEY(k)) => Some(k), _ => None } }

/// Comparação de datas que dão a volta (RFC 1982): a <= b
fn antes_ou_igual(a: u32, b: u32) -> bool { b.wrapping_sub(a) < 1 << 31 }

pub struct Conferida { pub partes: u8, pub ttl: u32 }

/// Alguma assinatura do conjunto vale com as chaves da zona?
pub fn conferir(regs: &[Record], sigs: &[Record], zona: &Name, chaves: &[DNSKEY], agora: u32, contas: &AtomicU32) -> Option<Conferida> {
    let (dono, tipo) = (&regs.first()?.name, regs.first()?.record_type());
    for s in sigs.iter().filter_map(assinatura) {
        let i = s.input();
        if i.type_covered != tipo || i.signer_name != *zona || !zona.zone_of(dono) || i.num_labels > dono.num_labels() { continue; }
        let (de, ate) = (i.sig_inception.get(), i.sig_expiration.get()); let f = folga(de, ate);
        if !antes_ou_igual(de, agora.wrapping_add(f)) || !antes_ou_igual(agora, ate.wrapping_add(f)) { tracing::trace!(%dono, %tipo, de, ate, agora, "assinatura fora da validade"); continue; }
        for k in chaves.iter().filter(|k| k.zone_key() && !k.revoke() && k.public_key().algorithm() == i.algorithm && k.calculate_key_tag().ok() == Some(i.key_tag)).take(4) {
            if contas.fetch_add(1, Relaxed) >= MAX_CONTAS { return None; }
            match k.verify_rrsig(dono, DNSClass::IN, s, regs.iter()) {
                // na folga (já vencida) vale pouco tempo
                Ok(()) => return Some(Conferida { partes: i.num_labels, ttl: i.original_ttl.min(if antes_ou_igual(agora, ate) { ate.wrapping_sub(agora).max(60) } else { 300 }) }),
                Err(e) => tracing::trace!(%dono, %tipo, tag = i.key_tag, %e, "assinatura não confere"),
            }
        }
    }
    None
}

/// As assinaturas são de uma chave RSA com menos de 1024 bits? A biblioteca não confere essas, e com razão: dá para quebrar.
/// Zona que só assina assim (cbn.net.id, 512 bits) vale como sem assinatura, em vez de sair do ar.
pub fn chave_curta<'a>(mut sigs: impl Iterator<Item = &'a Record>, chaves: &[DNSKEY]) -> bool {
    use hickory_proto::dnssec::Algorithm::*;
    sigs.any(|r| assinatura(r).is_some_and(|s| chaves.iter().any(|k| {
        let p = k.public_key();
        matches!(p.algorithm(), RSASHA1NSEC3SHA1 | RSASHA256 | RSASHA512) && p.public_bytes().len() < 128 && k.calculate_key_tag().ok() == Some(s.input().key_tag)
    })))
}

/// Registros NSEC/NSEC3 já conferidos de uma zona.
pub struct Provas<'a> { zona: &'a Name, nsec: Vec<(&'a Name, &'a Name, &'a RecordTypeSet)>, nsec3: Vec<(String, String, &'a NSEC3)> }

#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Negativa { Provada, SemAssinatura, Falta }
#[derive(Debug, PartialEq, Clone, Copy)]
pub enum Corte { /// delegação provada sem DS: dali para baixo não há assinatura
    Inseguro, /// o nome não começa uma zona
    Nenhum, Falta }

fn b32(b: &[u8]) -> String { data_encoding::BASE32_DNSSEC.encode(b).to_ascii_lowercase() }

impl<'a> Provas<'a> {
    pub fn novas(zona: &'a Name, regs: &'a [Record]) -> Self {
        let mut p = Provas { zona, nsec: vec![], nsec3: vec![] };
        for r in regs {
            match &r.data {
                RData::DNSSEC(DNSSECRData::NSEC(n)) => p.nsec.push((&r.name, n.next_domain_name(), n.type_set())),
                RData::DNSSEC(DNSSECRData::NSEC3(n)) if r.name.base_name() == *zona => {
                    if let Some(h) = r.name.iter().next() { p.nsec3.push((String::from_utf8_lossy(h).to_ascii_lowercase(), b32(n.next_hashed_owner_name()), n)); }
                }
                _ => {}
            }
        }
        p
    }
    pub fn vazias(&self) -> bool { self.nsec.is_empty() && self.nsec3.is_empty() }
    pub fn voltas_demais(&self) -> bool { self.nsec3.iter().any(|x| x.2.iterations() > MAX_VOLTAS) }

    // ---- NSEC ----
    fn n_igual(&self, n: &Name) -> Option<&RecordTypeSet> { self.nsec.iter().find(|x| x.0 == n).map(|x| x.2) }
    /// O NSEC que passa por cima do nome. O de uma delegação (ou DNAME) acima dele não fala do que está abaixo.
    fn n_cobre(&self, n: &Name) -> Option<(&Name, &Name)> {
        self.nsec.iter().find(|(d, p, t)| {
            let entre = if *d < *p { *d < n && n < *p } else { *d < n && self.zona.zone_of(n) };
            entre && !(d.zone_of(n) && ((t.contains(RecordType::NS) && !t.contains(RecordType::SOA)) || t.contains(RecordType::DNAME)))
        }).map(|x| (x.0, x.1))
    }
    /// O nome mais próximo que existe acima de n, segundo o NSEC que o cobre.
    fn n_acima(n: &Name, (d, p): (&Name, &Name)) -> Name {
        (0..n.num_labels()).rev().map(|k| n.trim_to(k as usize)).find(|a| a.zone_of(d) || a.zone_of(p)).unwrap_or_else(Name::root)
    }
    // ---- NSEC3 ----
    fn resumo(&self, n: &Name) -> Option<String> { let x = self.nsec3.first()?.2; x.hash_algorithm().hash(x.salt(), &n.to_lowercase(), x.iterations()).ok().map(|h| b32(h.as_ref())) }
    fn h_igual(&self, n: &Name) -> Option<&NSEC3> { let h = self.resumo(n)?; self.nsec3.iter().find(|x| x.0 == h).map(|x| x.2) }
    fn h_cobre(&self, n: &Name) -> Option<&NSEC3> { let h = self.resumo(n)?; self.nsec3.iter().find(|(d, p, _)| if d < p { *d < h && h < *p } else { h > *d || h < *p }).map(|x| x.2) }
    /// (nome mais próximo que existe, NSEC3 que cobre o seguinte)
    fn h_acima(&self, n: &Name) -> Option<(Name, &NSEC3)> {
        let base = self.zona.num_labels();
        for k in (base..n.num_labels()).rev() {
            let a = n.trim_to(k as usize);
            if let Some(x) = self.h_igual(&a) {
                let t = x.type_set();
                if t.contains(RecordType::DNAME) || (t.contains(RecordType::NS) && !t.contains(RecordType::SOA)) { return None; }
                return self.h_cobre(&n.trim_to(k as usize + 1)).map(|c| (a, c));
            }
        }
        None
    }

    /// O nome tem um NSEC/NSEC3 próprio, que não lista o tipo.
    fn sem_tipo_no_nome(t: &RecordTypeSet, tipo: RecordType) -> Negativa {
        // é uma delegação sem DS: o que está dentro dela não tem assinatura (servidor do pai respondendo pela filha, www.shoppersdrugmart.ca)
        if tipo != RecordType::DS && t.contains(RecordType::NS) && !t.contains(RecordType::SOA) && !t.contains(RecordType::DS) { return Negativa::SemAssinatura; }
        if Self::sem_tipo(t, tipo) { Negativa::Provada } else { Negativa::Falta }
    }
    fn sem_tipo(t: &RecordTypeSet, tipo: RecordType) -> bool {
        if t.contains(tipo) || t.contains(RecordType::CNAME) { return false; }
        let delegacao = t.contains(RecordType::NS) && !t.contains(RecordType::SOA);
        // o lado de cima da delegação só fala do DS; o de baixo (com SOA) não fala dele
        if tipo == RecordType::DS { !t.contains(RecordType::SOA) } else { !delegacao }
    }
    /// O nome existe, mas não tem o tipo.
    pub fn sem_dado(&self, n: &Name, tipo: RecordType) -> Negativa {
        if let Some(t) = self.n_igual(n) { return if n.is_root() && tipo == RecordType::DS { Negativa::Provada } else { Self::sem_tipo_no_nome(t, tipo) }; }
        if let Some(c) = self.n_cobre(n) {
            if n.zone_of(c.1) { return Negativa::Provada; }   // só há nomes abaixo dele
            let coringa = Self::n_acima(n, c).into_wildcard_seguro();
            return if self.n_igual(&coringa).is_some_and(|t| Self::sem_tipo(t, tipo)) { Negativa::Provada } else { Negativa::Falta };
        }
        if let Some(x) = self.h_igual(n) { return Self::sem_tipo_no_nome(x.type_set(), tipo); }
        if let Some((a, c)) = self.h_acima(n) {
            if self.h_igual(&a.into_wildcard_seguro()).is_some_and(|x| Self::sem_tipo(x.type_set(), tipo)) { return Negativa::Provada; }
            if c.opt_out() { return Negativa::SemAssinatura; }
        }
        Negativa::Falta
    }
    pub fn nao_existe(&self, n: &Name) -> Negativa {
        if let Some(c) = self.n_cobre(n) {
            if n.zone_of(c.1) { return Negativa::Falta; }
            return if self.n_cobre(&Self::n_acima(n, c).into_wildcard_seguro()).is_some() { Negativa::Provada } else { Negativa::Falta };
        }
        if let Some((a, c)) = self.h_acima(n) {
            if c.opt_out() { return Negativa::SemAssinatura; }
            if self.h_cobre(&a.into_wildcard_seguro()).is_some() { return Negativa::Provada; }
        }
        Negativa::Falta
    }
    /// Resposta tirada de um coringa com `partes` rótulos: o nome exato não pode existir.
    pub fn coringa_vale(&self, n: &Name, partes: u8) -> bool { let s = n.trim_to(partes as usize + 1); self.n_cobre(n).is_some() || self.h_cobre(&s).is_some() }
    /// O que a negativa do DS de z diz: ali começa uma zona sem assinatura?
    pub fn corte(&self, z: &Name) -> Corte {
        let tipos = |t: &RecordTypeSet| if t.contains(RecordType::DS) || t.contains(RecordType::SOA) { Corte::Falta } else if t.contains(RecordType::NS) { Corte::Inseguro } else { Corte::Nenhum };
        if let Some(t) = self.n_igual(z) { return tipos(t); }
        if self.n_cobre(z).is_some() { return Corte::Nenhum; }
        if let Some(x) = self.h_igual(z) { return tipos(x.type_set()); }
        match self.h_acima(z) { Some((_, c)) if c.opt_out() => Corte::Inseguro, Some(_) => Corte::Nenhum, None => Corte::Falta }
    }
}

trait Coringa { fn into_wildcard_seguro(self) -> Name; }
impl Coringa for Name { fn into_wildcard_seguro(self) -> Name { Name::from_ascii("*").and_then(|x| x.append_domain(&self)).unwrap_or(self) } }

#[cfg(test)]
mod testes {
    use super::*;
    use hickory_proto::dnssec::rdata::NSEC;
    use hickory_proto::dnssec::Nsec3HashAlgorithm;
    use RecordType as T;
    fn n(s: &str) -> Name { Name::from_ascii(s).unwrap() }
    fn nsec(d: &str, p: &str, t: &[T]) -> Record { Record::from_rdata(n(d), 60, RData::DNSSEC(DNSSECRData::NSEC(NSEC::new(n(p), t.iter().copied())))) }
    /// NSEC3 cujo dono é o resumo de `nome` (ou logo antes dele, para cobrir) numa zona
    fn nsec3(zona: &str, nome: &str, cobrir: bool, opt: bool, t: &[T]) -> Record {
        let mut h = Nsec3HashAlgorithm::SHA1.hash(&[], &n(nome), 0).unwrap().as_ref().to_vec(); let mut prox = h.clone();
        *prox.last_mut().unwrap() = prox.last().unwrap().wrapping_add(1); if cobrir { let u = h.last_mut().unwrap(); *u = u.wrapping_sub(1); }
        Record::from_rdata(n(&format!("{}.{zona}", b32(&h))), 60, RData::DNSSEC(DNSSECRData::NSEC3(NSEC3::new(Nsec3HashAlgorithm::SHA1, opt, 0, vec![], prox, t.iter().copied()))))
    }

    #[test]
    fn nsec_prova_que_o_nome_nao_existe() {
        let z = n("ex."); let l = [nsec("b.ex.", "d.ex.", &[T::A]), nsec("ex.", "b.ex.", &[T::SOA, T::NS])];
        let p = Provas::novas(&z, &l);
        assert_eq!(p.nao_existe(&n("c.ex.")), Negativa::Provada);
        assert_eq!(p.nao_existe(&n("e.ex.")), Negativa::Falta);
        // sem a prova do coringa, *.ex poderia responder
        assert_eq!(Provas::novas(&z, &l[..1]).nao_existe(&n("c.ex.")), Negativa::Falta);
    }
    #[test]
    fn nsec_prova_que_falta_o_tipo() {
        let z = n("ex."); let l = [nsec("b.ex.", "d.ex.", &[T::A]), nsec("s.ex.", "t.ex.", &[T::NS]), nsec("k.ex.", "x.m.ex.", &[T::A])];
        let p = Provas::novas(&z, &l);
        assert_eq!(p.sem_dado(&n("b.ex."), T::AAAA), Negativa::Provada);
        assert_eq!(p.sem_dado(&n("b.ex."), T::A), Negativa::Falta);
        assert_eq!(p.sem_dado(&n("s.ex."), T::DS), Negativa::Provada);
        assert_eq!(p.sem_dado(&n("s.ex."), T::A), Negativa::SemAssinatura);   // delegação sem DS: a filha não tem assinatura
        let com_ds = [nsec("s.ex.", "t.ex.", &[T::NS, T::DS])];
        assert_eq!(Provas::novas(&z, &com_ds).sem_dado(&n("s.ex."), T::A), Negativa::Falta);   // com DS, só ela pode dizer
        assert_eq!(p.sem_dado(&n("m.ex."), T::A), Negativa::Provada);   // só existe x.m.ex
        assert_eq!(p.nao_existe(&n("m.ex.")), Negativa::Falta);
        assert_eq!(p.nao_existe(&n("a.s.ex.")), Negativa::Falta);   // debaixo da delegação
    }
    #[test]
    fn corte_diz_onde_a_assinatura_acaba() {
        let z = n("ex."); let l = [nsec("s.ex.", "t.ex.", &[T::NS]), nsec("a.ex.", "c.ex.", &[T::A]), nsec("f.ex.", "g.ex.", &[T::NS, T::DS])];
        let p = Provas::novas(&z, &l);
        assert_eq!((p.corte(&n("s.ex.")), p.corte(&n("a.ex.")), p.corte(&n("b.ex.")), p.corte(&n("f.ex.")), p.corte(&n("z.ex."))), (Corte::Inseguro, Corte::Nenhum, Corte::Nenhum, Corte::Falta, Corte::Falta));
    }
    #[test]
    fn nsec3_com_e_sem_opt_out() {
        let z = n("ex."); let topo = nsec3("ex.", "ex.", false, false, &[T::SOA, T::NS]);
        for (opt, corte, nega) in [(true, Corte::Inseguro, Negativa::SemAssinatura), (false, Corte::Nenhum, Negativa::Provada)] {
            let l = [topo.clone(), nsec3("ex.", "x.ex.", true, opt, &[]), nsec3("ex.", "*.ex.", true, false, &[])];
            let p = Provas::novas(&z, &l);
            assert_eq!(p.corte(&n("x.ex.")), corte); assert_eq!(p.nao_existe(&n("x.ex.")), nega); assert_eq!(p.nao_existe(&n("a.x.ex.")), nega);
        }
        let so = [nsec3("ex.", "x.ex.", true, true, &[])];   // sem o nome de cima não prova nada
        assert_eq!(Provas::novas(&z, &so).corte(&n("x.ex.")), Corte::Falta);
        let igual = [nsec3("ex.", "y.ex.", false, false, &[T::NS])];
        assert_eq!(Provas::novas(&z, &igual).corte(&n("y.ex.")), Corte::Inseguro);
    }
    #[test]
    fn folga_como_a_do_unbound() { assert_eq!((folga(0, 1000), folga(0, 864_000), folga(0, 9_000_000)), (3600, 86_400, 86_400)); assert_eq!(folga(0, 100_000), 10_000); }
    #[test]
    fn datas_dao_a_volta() { assert!(antes_ou_igual(1, 2) && !antes_ou_igual(2, 1) && antes_ou_igual(u32::MAX - 5, 5) && !antes_ou_igual(5, u32::MAX - 5)); }
}
