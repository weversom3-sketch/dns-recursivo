//! dnstap: manda uma cópia de cada resposta dada aos clientes para um socket
//! Unix, no mesmo formato do Unbound (`dnstap-log-client-response-messages`),
//! para sistemas que já leem o uso do DNS por ali.
//!
//! Protocolo: Frame Streams bidirecional (READY → ACCEPT → START → dados),
//! tipo de conteúdo "protobuf:dnstap.Dnstap". A mensagem protobuf é montada
//! à mão (poucos campos) para não depender de gerador de código.
//!
//! Se o leitor não estiver no ar, as mensagens são descartadas e contadas;
//! o DNS nunca espera pelo dnstap.

use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::mpsc;

pub const CONTENT_TYPE: &[u8] = b"protobuf:dnstap.Dnstap";

const FSTRM_ACCEPT: u32 = 1;
const FSTRM_START: u32 = 2;
const FSTRM_STOP: u32 = 3;
const FSTRM_READY: u32 = 4;
const FSTRM_FIELD_CONTENT_TYPE: u32 = 1;

/// Mensagens na fila antes de começar a descartar.
const FILA: usize = 20_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protocolo {
    Udp,
    Tcp,
}

#[derive(Default)]
pub struct Contadores {
    pub enviadas: AtomicU64,
    pub descartadas: AtomicU64,
    pub conexoes: AtomicU64,
}

/// Ponto de envio usado pelo servidor. Barato de clonar.
#[derive(Clone)]
pub struct Dnstap {
    tx: mpsc::Sender<Vec<u8>>,
    pub contadores: Arc<Contadores>,
    identidade: Option<Vec<u8>>,
}

impl Dnstap {
    /// Começa a tarefa que conecta e reconecta no socket.
    pub fn iniciar(socket: String, identidade: Option<String>) -> Self {
        let (tx, rx) = mpsc::channel(FILA);
        let contadores = Arc::new(Contadores::default());
        tokio::spawn(laco_de_envio(socket, rx, contadores.clone()));
        Self { tx, contadores, identidade: identidade.map(String::into_bytes) }
    }

    /// Registra uma resposta enviada a um cliente.
    pub fn resposta_ao_cliente(&self, cliente: SocketAddr, local: SocketAddr, proto: Protocolo, resposta: &[u8]) {
        let agora = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default();
        let msg = montar_client_response(cliente, local, proto, agora, resposta, self.identidade.as_deref());
        if self.tx.try_send(msg).is_err() {
            self.contadores.descartadas.fetch_add(1, Relaxed);
        }
    }
}

async fn laco_de_envio(socket: String, mut rx: mpsc::Receiver<Vec<u8>>, c: Arc<Contadores>) {
    let mut espera = Duration::from_millis(500);
    loop {
        match conectar(&socket).await {
            Ok(mut s) => {
                c.conexoes.fetch_add(1, Relaxed);
                tracing::info!(%socket, "dnstap conectado");
                espera = Duration::from_millis(500);
                // Envia até a conexão cair.
                while let Some(m) = rx.recv().await {
                    let mut quadro = Vec::with_capacity(m.len() + 4);
                    quadro.extend_from_slice(&(m.len() as u32).to_be_bytes());
                    quadro.extend_from_slice(&m);
                    if s.write_all(&quadro).await.is_err() {
                        c.descartadas.fetch_add(1, Relaxed);
                        break;
                    }
                    c.enviadas.fetch_add(1, Relaxed);
                }
                if rx.is_closed() {
                    let _ = s.write_all(&quadro_controle(FSTRM_STOP, false)).await;
                    return;
                }
                tracing::warn!(%socket, "dnstap desconectado, tentando de novo");
            }
            Err(e) => {
                tracing::debug!(%socket, %e, "dnstap sem leitor");
            }
        }
        // Sem leitor: descarta o que estiver na fila para não acumular memória.
        while let Ok(_) = rx.try_recv() {
            c.descartadas.fetch_add(1, Relaxed);
        }
        tokio::time::sleep(espera).await;
        espera = (espera * 2).min(Duration::from_secs(10));
    }
}

async fn conectar(socket: &str) -> std::io::Result<UnixStream> {
    let mut s = tokio::time::timeout(Duration::from_secs(3), UnixStream::connect(socket)).await??;
    s.write_all(&quadro_controle(FSTRM_READY, true)).await?;
    let tipo = tokio::time::timeout(Duration::from_secs(3), ler_controle(&mut s)).await??;
    if tipo != FSTRM_ACCEPT {
        return Err(std::io::Error::other(format!("dnstap: esperava ACCEPT, veio {tipo}")));
    }
    s.write_all(&quadro_controle(FSTRM_START, true)).await?;
    Ok(s)
}

/// Quadro de controle do Frame Streams: 0 (escape), tamanho, tipo e campos.
pub fn quadro_controle(tipo: u32, com_content_type: bool) -> Vec<u8> {
    let mut corpo = tipo.to_be_bytes().to_vec();
    if com_content_type {
        corpo.extend_from_slice(&FSTRM_FIELD_CONTENT_TYPE.to_be_bytes());
        corpo.extend_from_slice(&(CONTENT_TYPE.len() as u32).to_be_bytes());
        corpo.extend_from_slice(CONTENT_TYPE);
    }
    let mut q = 0u32.to_be_bytes().to_vec();
    q.extend_from_slice(&(corpo.len() as u32).to_be_bytes());
    q.extend_from_slice(&corpo);
    q
}

/// Lê um quadro de controle e devolve o tipo.
pub async fn ler_controle<S: AsyncReadExt + Unpin>(s: &mut S) -> std::io::Result<u32> {
    let mut b4 = [0u8; 4];
    s.read_exact(&mut b4).await?;
    if u32::from_be_bytes(b4) != 0 {
        return Err(std::io::Error::other("dnstap: esperava quadro de controle"));
    }
    s.read_exact(&mut b4).await?;
    let n = u32::from_be_bytes(b4) as usize;
    if !(4..=512).contains(&n) {
        return Err(std::io::Error::other("dnstap: quadro de controle com tamanho inválido"));
    }
    let mut corpo = vec![0u8; n];
    s.read_exact(&mut corpo).await?;
    Ok(u32::from_be_bytes([corpo[0], corpo[1], corpo[2], corpo[3]]))
}

// ---------- protobuf (dnstap.proto) ----------

fn varint(out: &mut Vec<u8>, mut v: u64) {
    while v >= 0x80 {
        out.push((v as u8) | 0x80);
        v >>= 7;
    }
    out.push(v as u8);
}

fn campo_varint(out: &mut Vec<u8>, num: u32, v: u64) {
    varint(out, ((num as u64) << 3) | 0);
    varint(out, v);
}

fn campo_bytes(out: &mut Vec<u8>, num: u32, b: &[u8]) {
    varint(out, ((num as u64) << 3) | 2);
    varint(out, b.len() as u64);
    out.extend_from_slice(b);
}

fn campo_fixed32(out: &mut Vec<u8>, num: u32, v: u32) {
    varint(out, ((num as u64) << 3) | 5);
    out.extend_from_slice(&v.to_le_bytes());
}

fn ip_bytes(ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => v4.octets().to_vec(),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => v4.octets().to_vec(),
            None => v6.octets().to_vec(),
        },
    }
}

fn eh_v6(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_none())
}

/// Monta `Dnstap { type: MESSAGE, message: Message { type: CLIENT_RESPONSE, ... } }`
/// com os mesmos campos que o Unbound preenche.
pub fn montar_client_response(
    cliente: SocketAddr,
    local: SocketAddr,
    proto: Protocolo,
    agora: Duration,
    resposta: &[u8],
    identidade: Option<&[u8]>,
) -> Vec<u8> {
    let mut m = Vec::with_capacity(resposta.len() + 64);
    campo_varint(&mut m, 1, 6); // Message.type = CLIENT_RESPONSE
    campo_varint(&mut m, 2, if eh_v6(cliente.ip()) { 2 } else { 1 }); // socket_family
    campo_varint(&mut m, 3, match proto { Protocolo::Udp => 1, Protocolo::Tcp => 2 }); // socket_protocol
    campo_bytes(&mut m, 4, &ip_bytes(cliente.ip())); // query_address
    campo_bytes(&mut m, 5, &ip_bytes(local.ip())); // response_address
    campo_varint(&mut m, 6, cliente.port() as u64); // query_port
    campo_varint(&mut m, 7, local.port() as u64); // response_port
    campo_varint(&mut m, 12, agora.as_secs()); // response_time_sec
    campo_fixed32(&mut m, 13, agora.subsec_nanos()); // response_time_nsec
    campo_bytes(&mut m, 14, resposta); // response_message

    let mut d = Vec::with_capacity(m.len() + 16);
    if let Some(id) = identidade {
        campo_bytes(&mut d, 1, id); // identity
    }
    campo_bytes(&mut d, 14, &m); // message
    campo_varint(&mut d, 15, 1); // type = MESSAGE
    d
}

#[cfg(test)]
pub mod teste {
    //! Decodificador mínimo, só para os testes conferirem o que foi enviado.
    use std::collections::HashMap;

    pub fn ler_varint(b: &[u8], i: &mut usize) -> u64 {
        let mut v = 0u64;
        let mut s = 0;
        loop {
            let x = b[*i];
            *i += 1;
            v |= ((x & 0x7f) as u64) << s;
            if x < 0x80 {
                return v;
            }
            s += 7;
        }
    }

    /// Campos de um nível: número -> valores (varint como u64 em bytes LE, bytes como estão).
    pub fn campos(b: &[u8]) -> HashMap<u32, Vec<Vec<u8>>> {
        let mut out: HashMap<u32, Vec<Vec<u8>>> = HashMap::new();
        let mut i = 0;
        while i < b.len() {
            let k = ler_varint(b, &mut i);
            let (num, tipo) = ((k >> 3) as u32, k & 7);
            let v = match tipo {
                0 => ler_varint(b, &mut i).to_le_bytes().to_vec(),
                2 => {
                    let n = ler_varint(b, &mut i) as usize;
                    let v = b[i..i + n].to_vec();
                    i += n;
                    v
                }
                5 => {
                    let v = b[i..i + 4].to_vec();
                    i += 4;
                    v
                }
                _ => panic!("tipo protobuf inesperado {tipo}"),
            };
            out.entry(num).or_default().push(v);
        }
        out
    }

    pub fn u(v: &[u8]) -> u64 {
        let mut a = [0u8; 8];
        a[..v.len().min(8)].copy_from_slice(&v[..v.len().min(8)]);
        u64::from_le_bytes(a)
    }
}

#[cfg(test)]
mod tests {
    use super::teste::*;
    use super::*;

    #[test]
    fn client_response_tem_os_campos_do_unbound() {
        let cli: SocketAddr = "198.51.100.7:40000".parse().unwrap();
        let loc: SocketAddr = "192.0.2.53:53".parse().unwrap();
        let d = montar_client_response(cli, loc, Protocolo::Udp, Duration::new(1_700_000_000, 5), b"RESP", None);
        let top = campos(&d);
        assert_eq!(u(&top[&15][0]), 1);
        assert!(!top.contains_key(&1), "sem identity, como no Unbound");
        let m = campos(&top[&14][0]);
        assert_eq!(u(&m[&1][0]), 6);
        assert_eq!(u(&m[&2][0]), 1);
        assert_eq!(u(&m[&3][0]), 1);
        assert_eq!(m[&4][0], vec![198, 51, 100, 7]);
        assert_eq!(m[&5][0], vec![192, 0, 2, 53]);
        assert_eq!(u(&m[&6][0]), 40000);
        assert_eq!(u(&m[&7][0]), 53);
        assert_eq!(u(&m[&12][0]), 1_700_000_000);
        assert_eq!(m[&13][0], 5u32.to_le_bytes().to_vec());
        assert_eq!(m[&14][0], b"RESP".to_vec());
    }

    #[test]
    fn ipv6_e_tcp() {
        let cli: SocketAddr = "[2001:db8::10]:5555".parse().unwrap();
        let loc: SocketAddr = "[::2]:53".parse().unwrap();
        let d = montar_client_response(cli, loc, Protocolo::Tcp, Duration::new(1, 0), b"X", Some(b"box"));
        let top = campos(&d);
        assert_eq!(top[&1][0], b"box".to_vec());
        let m = campos(&top[&14][0]);
        assert_eq!(u(&m[&2][0]), 2);
        assert_eq!(u(&m[&3][0]), 2);
        assert_eq!(m[&4][0].len(), 16);
    }

    #[test]
    fn quadro_ready_tem_content_type() {
        let q = quadro_controle(FSTRM_READY, true);
        assert_eq!(&q[0..4], &[0, 0, 0, 0]);
        let n = u32::from_be_bytes([q[4], q[5], q[6], q[7]]) as usize;
        assert_eq!(q.len(), 8 + n);
        assert!(q.windows(CONTENT_TYPE.len()).any(|w| w == CONTENT_TYPE));
    }
}
