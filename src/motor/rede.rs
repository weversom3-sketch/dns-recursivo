//! Uma pergunta a um servidor: UDP numa porta nova a cada vez, TCP se a resposta não couber, sem EDNS se ele não entender.
//! Guarda por servidor o tempo de resposta e as falhas, para escolher por quem começar.
use hickory_proto::op::{Edns, Message, MessageType, Query, ResponseCode};
use hickory_proto::rr::{DNSClass, Name, RecordType};
use lru::LruCache;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

#[derive(Debug, Clone, Copy, PartialEq)]
pub enum Falha { Tempo, Rede, Invalida }

#[derive(Clone, Copy, Default)]
struct Servidor { ms: Option<f32>, falhas: u32, parado_ate: Option<Instant>, sem_edns: bool }

pub struct Rede { servidores: Mutex<LruCache<IpAddr, Servidor>>, pub porta: u16, pub embaralhar: bool }

const EDNS_BYTES: u16 = 1232;
/// Na segunda tentativa a pergunta vai um pouco diferente: há servidor que guarda resposta velha para um formato exato de pergunta
/// (pns.dtag.de devolvia assinatura vencida para 1232 bytes, e a certa para qualquer outro tamanho).
const EDNS_BYTES_2: u16 = 1400;
const MS_DESCONHECIDO: f32 = 120.0;

impl Rede {
    pub fn nova(porta: u16, embaralhar: bool) -> Self { Self { servidores: Mutex::new(LruCache::new(NonZeroUsize::new(20_000).unwrap())), porta, embaralhar } }
    fn ver(&self, ip: IpAddr) -> Servidor { self.servidores.lock().unwrap().get(&ip).copied().unwrap_or_default() }
    fn mudar(&self, ip: IpAddr, f: impl FnOnce(&mut Servidor)) { f(self.servidores.lock().unwrap().get_or_insert_mut(ip, Servidor::default)) }
    /// Do que deve responder antes para o último recurso (quem vem falhando fica no fim, mas nunca de fora).
    pub fn ordenar(&self, ips: &mut [IpAddr]) {
        let agora = Instant::now();
        let mut nota: Vec<(bool, f32, IpAddr)> = ips.iter().map(|ip| {
            let s = self.ver(*ip);
            // um pouco de sorte: servidores parecidos dividem as perguntas, e os novos são experimentados
            (s.parado_ate.is_some_and(|t| t > agora), s.ms.unwrap_or(MS_DESCONHECIDO) * (0.8 + 0.4 * rand::random::<f32>()), *ip)
        }).collect();
        nota.sort_by(|a, b| a.0.cmp(&b.0).then(a.1.total_cmp(&b.1)));
        for (x, n) in ips.iter_mut().zip(nota) { *x = n.2; }
    }
    /// Quanto esperar deste servidor antes de perguntar também a outro.
    pub fn paciencia(&self, ip: IpAddr) -> Duration { Duration::from_millis((self.ver(ip).ms.unwrap_or(MS_DESCONHECIDO) * 2.5).clamp(150.0, 700.0) as u64) }

    pub async fn perguntar(&self, ip: IpAddr, nome: &Name, tipo: RecordType, outra: bool, simples: bool, prazo: Duration) -> Result<Message, Falha> {
        let t0 = Instant::now();
        let edns = !simples && !self.ver(ip).sem_edns;
        let mut r = self.uma(ip, nome, tipo, edns.then_some(if outra { EDNS_BYTES_2 } else { EDNS_BYTES }), prazo).await;
        if edns && matches!(&r, Ok(m) if matches!(m.metadata.response_code, ResponseCode::FormErr | ResponseCode::NotImp | ResponseCode::BADVERS)) {
            if let Ok(m) = self.uma(ip, nome, tipo, None, prazo).await {
                if m.metadata.response_code == ResponseCode::NoError || m.metadata.response_code == ResponseCode::NXDomain { self.mudar(ip, |s| s.sem_edns = true); }
                r = Ok(m);
            }
        }
        match &r {
            Ok(_) => { let ms = t0.elapsed().as_secs_f32() * 1000.0; self.mudar(ip, |s| { s.ms = Some(s.ms.map_or(ms, |a| a * 0.7 + ms * 0.3)); s.falhas = 0; s.parado_ate = None; }) }
            // muitos servidores ignoram os tipos novos (HTTPS): não quer dizer que estejam fora do ar
            Err(_) if !super::basico(tipo) => {}
            Err(_) => self.mudar(ip, |s| {
                s.falhas += 1; s.ms = Some((s.ms.unwrap_or(MS_DESCONHECIDO) * 1.5).min(3000.0));
                if s.falhas >= 2 { s.parado_ate = Some(Instant::now() + Duration::from_secs((5u64 << s.falhas.min(6)).min(120))); }
            }),
        }
        r
    }
    /// Respondeu, mas não serve para esta zona (recusou, não conhece): da próxima vez, depois dos outros.
    pub fn nao_serviu(&self, ip: IpAddr) { self.mudar(ip, |s| s.ms = Some((s.ms.unwrap_or(MS_DESCONHECIDO) * 1.3).min(3000.0))) }

    async fn uma(&self, ip: IpAddr, nome: &Name, tipo: RecordType, edns: Option<u16>, prazo: Duration) -> Result<Message, Falha> {
        let mut q = Message::query();
        q.metadata.id = rand::random();
        q.metadata.recursion_desired = false;
        q.metadata.checking_disabled = true;   // quem confere somos nós (o Unbound também manda assim)
        let mut n = nome.clone();
        if self.embaralhar { n.randomize_label_case(); }
        q.add_query(Query::query(n.clone(), tipo));
        if let Some(t) = edns { let mut e = Edns::new(); e.set_max_payload(t); e.set_version(0); e.set_dnssec_ok(true); q.set_edns(e); }
        let bytes = q.to_vec().map_err(|_| Falha::Invalida)?;
        let destino = SocketAddr::new(ip, self.porta);
        let confere = |b: &[u8]| -> Option<Message> {
            if b.len() < 12 || b[..2] != q.metadata.id.to_be_bytes() { return None; }
            let m = Message::from_vec(b).ok()?;
            if m.metadata.message_type != MessageType::Response { return None; }
            match m.queries.first() {
                Some(p) => (p.query_type() == tipo && p.query_class() == DNSClass::IN && if self.embaralhar { p.name().eq_case(&n) } else { *p.name() == n }).then_some(m),
                // só um erro pode vir sem repetir a pergunta
                None => (m.metadata.response_code != ResponseCode::NoError && m.metadata.response_code != ResponseCode::NXDomain).then_some(m),
            }
        };
        let udp = async {
            let local: IpAddr = if ip.is_ipv4() { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
            let s = UdpSocket::bind((local, 0)).await.map_err(|_| Falha::Rede)?;
            s.connect(destino).await.map_err(|_| Falha::Rede)?;
            s.send(&bytes).await.map_err(|_| Falha::Rede)?;
            let mut b = vec![0u8; 4096];
            loop {
                let t = s.recv(&mut b).await.map_err(|_| Falha::Rede)?;
                // resposta que não é desta pergunta: ignora e continua ouvindo (pode ser alguém tentando adivinhar)
                if let Some(m) = confere(&b[..t]) { return Ok(m); }
                // é a nossa, mas não dá para ler: cortada no meio ou malformada. Por TCP pode vir inteira
                if t >= 12 && b[..2] == q.metadata.id.to_be_bytes() && Message::from_vec(&b[..t]).is_err() { return Err(Falha::Invalida); }
            }
        };
        let r = tokio::time::timeout(prazo, udp).await.unwrap_or(Err(Falha::Tempo));
        match r { Ok(m) if !m.metadata.truncation => return Ok(m), Ok(_) | Err(Falha::Invalida) => {} Err(e) => return Err(e) }
        let tcp = async {
            let mut s = TcpStream::connect(destino).await.map_err(|_| Falha::Rede)?;
            let mut quadro = (bytes.len() as u16).to_be_bytes().to_vec(); quadro.extend_from_slice(&bytes);
            s.write_all(&quadro).await.map_err(|_| Falha::Rede)?;
            let t = s.read_u16().await.map_err(|_| Falha::Rede)? as usize;
            let mut b = vec![0u8; t];
            s.read_exact(&mut b).await.map_err(|_| Falha::Rede)?;
            confere(&b).ok_or(Falha::Invalida)
        };
        tokio::time::timeout(prazo.max(Duration::from_secs(2)), tcp).await.unwrap_or(Err(Falha::Tempo))
    }
}
