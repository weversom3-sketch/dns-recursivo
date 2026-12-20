# Instalação

Há um pacote para cada processador. Para saber qual usar, rode `uname -m`:

| `uname -m` | Pacote |
|---|---|
| `x86_64` | `linux-x86_64` (servidor, VPS, PC) |
| `aarch64` | `linux-arm64` (a maioria das TV box) |
| `armv7l` | `linux-armv7` (TV box mais antigas) |

## Teste na TV box

### Com Armbian ou outro Linux na TV box (recomendado)
A TV box vira um DNS de teste na rede local, na porta 53. Assim dá para apontar
o DNS de um celular ou PC para ela e navegar normalmente.
```sh
tar xzf revolution-dns-0.3.2-linux-arm64.tar.gz
cd revolution-dns-0.3.2
sh instalar.sh tvbox
systemctl start revolution-dns
dig @127.0.0.1 registro.br
```
Depois, no celular ou PC de teste, coloque o IP da TV box como DNS.
Para comparar com o Unbound, rode na TV box (troque pelo IP do seu Unbound):
```sh
sh comparar.sh dominios-teste.txt IP_DO_UNBOUND 53 127.0.0.1 53
```
Se o script avisar que a porta 53 está ocupada pelo systemd-resolved, ele mostra os comandos para liberar.

### Com o Android original da TV box (sem instalar nada)
Funciona como teste rápido, mas sem root o Android não abre a porta 53, então
o DNS fica na 5300 e o teste é feito com o `dig` de um PC na mesma rede.
No PC, com a depuração USB/rede ligada na TV box:
```sh
tar xzf revolution-dns-0.3.2-linux-arm64.tar.gz
adb connect IP_DA_TVBOX
adb push revolution-dns-0.3.2/revolution-dns revolution-dns-0.3.2/config.android.toml /data/local/tmp/
adb shell chmod 755 /data/local/tmp/revolution-dns
adb shell /data/local/tmp/revolution-dns /data/local/tmp/config.android.toml
```
Em outro terminal do PC:
```sh
dig @IP_DA_TVBOX -p 5300 registro.br
sh comparar.sh dominios-teste.txt IP_DO_UNBOUND 53 IP_DA_TVBOX 5300
```
Para parar, Ctrl+C no terminal do `adb shell`.

# No lugar do Unbound (produção)

Na máquina que hoje roda o Unbound, como root:
```sh
sh instalar.sh producao
```
O instalador lê do Unbound as redes liberadas, o dnstap e as opções de cache, cria
`/etc/revolution-dns/config.toml`, mostra as redes e pergunta se pode trocar.
A troca para o Unbound, liga o Revolution DNS e confere se ele resolve; se não resolver
em 30 segundos, religa o Unbound sozinho.

- Trocar depois: `sudo revolution-dns-trocar`
- Voltar ao Unbound: `sudo revolution-dns-voltar-unbound` (o Unbound continua instalado)

# Instalação no servidor, ao lado do Unbound

Este pacote coloca o DNS em Rust na **porta 5300**, sem tocar no Unbound (que segue na 53).
Assim dá para comparar os dois com tráfego real antes de qualquer troca.

## Requisitos (servidor e TV box com Linux)
- Linux com systemd (Debian, Ubuntu, Rocky, Alma…). O programa é estático: não precisa instalar Rust.
- `dig` para a comparação (`apt install dnsutils` ou `dnf install bind-utils`).
- Saída liberada para a porta 53 (UDP e TCP) na internet.

## Passo a passo (como root)
```sh
tar xzf revolution-dns-0.3.2-linux-x86_64.tar.gz
cd revolution-dns-0.3.2
sh instalar.sh servidor
nano /etc/revolution-dns/config.toml     # coloque as faixas dos clientes em [acl] allow
systemctl start revolution-dns
dig @127.0.0.1 -p 5300 registro.br
sh comparar.sh dominios-teste.txt
```

## Estatísticas para o seu sistema
`revolution-dns stats 127.0.0.1:9153` imprime no mesmo formato do `unbound-control stats_noreset`.
Se o seu sistema chama o `unbound-control`, basta apontar para este comando.

## Depois, para trocar de vez (só quando decidir)
1. Pare o Unbound na porta 53 ou mude ele de porta.
2. Em `/etc/revolution-dns/config.toml`, troque `5300` por `53` em `listen`.
3. `systemctl restart revolution-dns`.
Para voltar atrás: volte a porta para 5300 e religue o Unbound.

## Opcional: mais folga para picos de tráfego
```sh
sysctl -w net.core.rmem_max=8388608 net.core.rmem_default=8388608
```

## Remover
`sh desinstalar.sh`
