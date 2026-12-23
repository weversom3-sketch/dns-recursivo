//! SIGHUP no programa de verdade: relê redes e bloqueios sem reiniciar, e fica com as regras de antes se o arquivo tiver erro.
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RecordType};
use std::net::UdpSocket;
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::time::Duration;

struct Programa(Child);
impl Drop for Programa {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn porta_livre() -> u16 {
    UdpSocket::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// Nome que o teste nunca deixa chegar à internet: só interessa se foi recusado ou bloqueado.
fn perguntar(porta: u16, nome: &str) -> Option<ResponseCode> {
    let mut m = Message::new(7, MessageType::Query, OpCode::Query);
    m.add_query(Query::query(Name::from_str(nome).unwrap(), RecordType::ANY));
    let s = UdpSocket::bind("127.0.0.1:0").unwrap();
    s.set_read_timeout(Some(Duration::from_millis(300))).unwrap();
    s.send_to(&m.to_vec().unwrap(), ("127.0.0.1", porta)).ok()?;
    let mut b = [0u8; 1500];
    let n = s.recv(&mut b).ok()?;
    Some(Message::from_vec(&b[..n]).unwrap().metadata.response_code)
}

fn esperar(o_que: &str, f: impl Fn() -> bool) {
    for _ in 0..50 {
        if f() {
            return;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    panic!("não aconteceu em 5 segundos: {o_que}");
}

fn estatistica(porta: u16, chave: &str) -> String {
    let s = Command::new(env!("CARGO_BIN_EXE_revolution-dns")).args(["stats", &format!("127.0.0.1:{porta}")]).output().unwrap();
    let t = String::from_utf8(s.stdout).unwrap();
    t.lines().find_map(|l| l.strip_prefix(&format!("{chave}="))).unwrap_or("").to_string()
}

#[test]
fn sighup_troca_redes_e_bloqueios_sem_reiniciar() {
    let d = std::env::temp_dir().join(format!("revdns-recarregar-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let (cfg, lista, dns, st) = (d.join("config.toml"), d.join("bloqueados.txt"), porta_livre(), porta_livre());
    let gravar = |redes: &str, bloqueados: &str| {
        std::fs::write(&lista, bloqueados).unwrap();
        std::fs::write(&cfg, format!("listen = [\"127.0.0.1:{dns}\"]\nstats_listen = \"127.0.0.1:{st}\"\n[acl]\nallow = [{redes}]\n[recursor]\nipv6 = \"nao\"\n[blocklist]\nfile = \"{}\"\n", lista.display())).unwrap();
    };
    gravar("\"10.0.0.0/8\"", "# nada\n");
    let p = Programa(Command::new(env!("CARGO_BIN_EXE_revolution-dns")).arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
    let hup = || assert!(Command::new("kill").args(["-HUP", &p.0.id().to_string()]).status().unwrap().success());

    // ANY: quem está liberado recebe NOTIMP, quem está fora recebe REFUSED; nada sai para a internet
    esperar("subir recusando", || perguntar(dns, "exemplo.com.") == Some(ResponseCode::Refused));
    gravar("\"127.0.0.0/8\", \"10.0.0.0/8\"", "bloqueado.com\noutro.net\n");
    assert_eq!(perguntar(dns, "exemplo.com."), Some(ResponseCode::Refused), "só muda depois do SIGHUP");
    hup();
    esperar("rede liberada", || perguntar(dns, "exemplo.com.") == Some(ResponseCode::NotImp));
    esperar("contagem", || estatistica(st, "config.recargas") == "1");
    assert_eq!((estatistica(st, "config.redes"), estatistica(st, "config.bloqueados")), ("2".into(), "2".into()));

    std::fs::write(&cfg, "isto não é uma configuração").unwrap();
    hup();
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(perguntar(dns, "exemplo.com."), Some(ResponseCode::NotImp), "arquivo com erro: segue com as regras de antes");
    assert_eq!((estatistica(st, "config.recargas"), estatistica(st, "config.bloqueados")), ("1".into(), "2".into()));
    let _ = std::fs::remove_dir_all(&d);
}

#[test]
fn sighup_durante_a_partida_vira_releitura() {
    let d = std::env::temp_dir().join(format!("revdns-partida-{}", std::process::id()));
    std::fs::create_dir_all(&d).unwrap();
    let (cfg, lista, dns, st) = (d.join("config.toml"), d.join("bloqueados.txt"), porta_livre(), porta_livre());
    // lista grande: a partida demora o bastante para o sinal chegar no meio dela
    std::fs::write(&lista, (0..60_000).map(|i| format!("site{i}.exemplo.com\n")).collect::<String>()).unwrap();
    std::fs::write(&cfg, format!("listen = [\"127.0.0.1:{dns}\"]\nstats_listen = \"127.0.0.1:{st}\"\n[acl]\nallow = [\"127.0.0.0/8\"]\n[recursor]\nipv6 = \"auto\"\n[blocklist]\nfile = \"{}\"\n", lista.display())).unwrap();
    let mut p = Programa(Command::new(env!("CARGO_BIN_EXE_revolution-dns")).arg(&cfg).stdout(Stdio::null()).stderr(Stdio::null()).spawn().unwrap());
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(estatistica(st, "config.redes"), "", "o sinal tem de chegar antes de o DNS estar no ar");
    assert!(Command::new("kill").args(["-HUP", &p.0.id().to_string()]).status().unwrap().success());
    for _ in 0..150 {
        assert!(p.0.try_wait().unwrap().is_none(), "o SIGHUP encerrou o programa");
        if estatistica(st, "config.recargas") == "1" {
            break;
        }
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!((estatistica(st, "config.recargas"), estatistica(st, "config.bloqueados")), ("1".into(), "60000".into()));
    let _ = std::fs::remove_dir_all(&d);
}
