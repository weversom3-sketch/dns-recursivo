//! Registros guardados como bytes de uma mensagem DNS, com os nomes comprimidos. Um registro aberto ocupa 280 bytes na memória;
//! assim, uma resposta comum inteira cabe em menos de 100. Abre de novo a cada uso, o que custa poucos microssegundos.
use hickory_proto::dnssec::Proof;
use hickory_proto::op::{Message, OpCode};
use hickory_proto::rr::{Name, Record, RecordType};

#[derive(Debug, Clone)]
pub struct Compacto { bytes: Box<[u8]>, provas: Provas }
/// Quase sempre todos os registros têm a mesma marca de validação.
#[derive(Debug, Clone)]
enum Provas { Todas(Proof), Cada(Box<[Proof]>) }

impl Compacto {
    /// None se não der para codificar: aí não se guarda, e a próxima pergunta resolve de novo.
    pub fn fechar(secoes: [&[Record]; 3]) -> Option<Self> {
        let mut m = Message::response(0, OpCode::Query);
        m.insert_answers(secoes[0].to_vec()); m.insert_authorities(secoes[1].to_vec()); m.insert_additionals(secoes[2].to_vec());
        let bytes = m.to_vec().ok()?.into_boxed_slice();
        let todas = || secoes.iter().flat_map(|s| s.iter()).map(|r| r.proof);
        let p = todas().next().unwrap_or(Proof::Indeterminate);
        let c = Self { bytes, provas: if todas().all(|x| x == p) { Provas::Todas(p) } else { Provas::Cada(todas().collect()) } };
        // cortada por tamanho não serve
        let v = c.abrir()?; (0..3).all(|i| v[i].len() == secoes[i].len()).then_some(c)
    }
    pub fn abrir(&self) -> Option<[Vec<Record>; 3]> {
        let mut m = Message::from_vec(&self.bytes).ok()?;
        let mut v = [std::mem::take(&mut m.answers), std::mem::take(&mut m.authorities), std::mem::take(&mut m.additionals)];
        for (i, r) in v.iter_mut().flatten().enumerate() { r.proof = match &self.provas { Provas::Todas(p) => *p, Provas::Cada(l) => *l.get(i)? }; }
        Some(v)
    }
}

/// Nome (sem diferença de maiúsculas) e tipo num bloco só: chave dos caches. Um `Name` ocupa 80 bytes.
pub type Chave = Box<[u8]>;
pub fn chave(n: &Name, t: RecordType, extra: u8) -> Chave {
    let mut v = Vec::with_capacity(n.len() + 4);
    for r in n.iter() { v.push(r.len() as u8); v.extend(r.iter().map(u8::to_ascii_lowercase)); }
    v.push(0); v.extend_from_slice(&u16::from(t).to_be_bytes()); v.push(extra);
    v.into_boxed_slice()
}

#[cfg(test)]
mod testes {
    use super::*;
    use hickory_proto::rr::{rdata, RData};
    fn n(s: &str) -> Name { Name::from_ascii(s).unwrap() }
    #[test]
    fn abre_igual_ao_que_fechou() {
        let mut a = Record::from_rdata(n("Www.Exemplo.com."), 77, RData::A(rdata::A::new(192, 0, 2, 1))); a.proof = Proof::Secure;
        let mut c = Record::from_rdata(n("x.exemplo.com."), 5, RData::CNAME(rdata::CNAME(n("www.exemplo.com.")))); c.proof = Proof::Insecure;
        let d = Record::from_rdata(n("velho.com."), 60, RData::Unknown { code: RecordType::DNAME, rdata: rdata::NULL::with(vec![1, b'a', 0]) });
        for (x, y, z) in [(vec![c.clone(), a.clone()], vec![a.clone()], vec![]), (vec![], vec![], vec![]), (vec![d], vec![], vec![a.clone(), a.clone()])] {
            let v = Compacto::fechar([&x, &y, &z]).unwrap().abrir().unwrap();
            assert_eq!(v, [x.clone(), y.clone(), z.clone()]);
            for (r, s) in v.iter().flatten().zip(x.iter().chain(&y).chain(&z)) { assert_eq!((r.proof, r.ttl), (s.proof, s.ttl)); assert!(r.name.eq_case(&s.name)); }
        }
    }
    #[test]
    fn chave_ignora_maiusculas_e_separa_rotulos() {
        assert_eq!(chave(&n("A.b."), RecordType::A, 0), chave(&n("a.B."), RecordType::A, 0));
        assert_ne!(chave(&n("a.b."), RecordType::A, 0), chave(&n("ab."), RecordType::A, 0));
        assert_ne!(chave(&n("a.b."), RecordType::A, 0), chave(&n("a.b."), RecordType::A, 1));
        assert_ne!(chave(&n("a.b."), RecordType::A, 0), chave(&n("a.b."), RecordType::NS, 0));
    }
}
