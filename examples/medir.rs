// quanto pesa cada registro guardado: aberto na memória x em bytes, para respostas reais
use hickory_proto::op::{Message, Query}; use hickory_proto::rr::{Name, Record, RecordType, RData};
use std::net::UdpSocket;
fn main() {
    println!("Record {} Name {} RData {}", size_of::<Record>(), size_of::<Name>(), size_of::<RData>());
    let s = UdpSocket::bind("127.0.0.1:0").unwrap(); s.set_read_timeout(Some(std::time::Duration::from_secs(12))).unwrap();
    let (mut n, mut regs, mut aberto, mut bytes) = (0usize, 0usize, 0usize, 0usize);
    for l in std::fs::read_to_string("/root/mapa/dns-teste/nomes2.txt").unwrap().lines().step_by(9) {
        let mut p = l.split_whitespace(); let (nome, t) = (p.next().unwrap(), p.next().unwrap());
        let mut m = Message::query(); m.metadata.recursion_desired = true; m.add_query(Query::query(Name::from_ascii(nome).unwrap(), t.parse::<RecordType>().unwrap()));
        s.send_to(&m.to_vec().unwrap(), "127.0.0.1:5397").unwrap(); let mut b = [0u8; 4096]; let Ok((k, _)) = s.recv_from(&mut b) else { continue };
        let r = Message::from_vec(&b[..k]).unwrap(); let q = r.answers.len() + r.authorities.len();
        n += 1; regs += q; aberto += q * size_of::<Record>(); bytes += k;
    }
    println!("{n} respostas, {:.1} registros cada; aberto {} B cada (sem contar o que fica fora da struct), em bytes {} B", regs as f32 / n as f32, aberto / n, bytes / n);
}
