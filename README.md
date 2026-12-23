# Revolution DNS

Servidor DNS recursivo para provedor de internet, feito em Rust e com **motor próprio**: pergunta direto aos servidores
raiz e segue até o dono do nome, sem depender do Google nem da Cloudflare. Confere as assinaturas DNSSEC, guarda as
respostas em cache e fala o mesmo formato de estatísticas do Unbound.

> [!WARNING]
> **Novo, em avaliação.** O motor próprio nasceu em 23/12/2026 e está nos primeiros dias de uso, comparado com o Unbound.
> Mantenha o Unbound instalado para poder voltar.
> A última versão com o motor da biblioteca Hickory está na marca `v0.4.5-hickory`.

## Como está o teste

Os dois recebem as mesmas perguntas, ao mesmo tempo, na mesma máquina. Resultados parciais de 23/12/2026:

| Provedor simulado: 160 clientes em horário de pico (30 min, 151 mil perguntas) | Revolution DNS | Unbound |
|---|---|---|
| Falhas confirmadas (o 1.1.1.1 responde e ele não) | 8 | 10 |
| Sem resposta em 5 segundos | 95 | 303 |
| Metade das respostas em até | 1,1 ms | 0,9 ms |
| 95% das respostas em até | 192 ms | 239 ms |
| Memória | 56 MB | 119 MB |

O Unbound usa a configuração de um provedor de verdade (4 núcleos, 192 MB de cache). O cache dos dois começou vazio.
São minutos, não semanas: servem para acompanhar, não para concluir.

Também foram 7,5 horas de carga pesada, com 38 milhões de perguntas sobre os 200 mil sites mais acessados do mundo:
nenhuma queda, e a memória parou em 193 MB com 300 mil respostas guardadas.

## O que faz

**Resolve**
- **Motor próprio:** parte dos 13 servidores raiz. Se um servidor demora, falha ou responde errado, pergunta a outro.
- **DNSSEC:** ligado por padrão. Resposta forjada vira SERVFAIL, nunca chega ao cliente.
- **IPv6 automático:** usa para falar com os servidores lá fora só enquanto ele funcionar.
- **Consultas iguais ao mesmo tempo** viram uma só ida à internet.

**Guarda**
- **Cache compacto:** respostas positivas e negativas em bytes, com limite de entradas e faxina do que venceu.
- **serve-expired:** se a internet falhar, entrega a resposta vencida (TTL 30) por até 24 horas.
- **prefetch:** renova sozinho os nomes perto de vencer.

**Protege**
- **Controle de acesso:** só as redes em `[acl] allow` são atendidas; o resto recebe REFUSED.
- **Lista de bloqueio:** um domínio por linha (ordens judiciais, Anatel); vale também para os subdomínios.
- **Contra abuso:** ANY, AXFR e IXFR recusados, UDP até 1232 bytes, limite de conexões e de consultas em andamento.

**Conversa com o resto**
- **Estatísticas do Unbound:** `revolution-dns stats` imprime as mesmas chaves do `unbound-control stats_noreset`. Também em JSON (`/stats`) por HTTP.
- **dnstap:** manda cada resposta dada aos clientes para um leitor, com os mesmos campos do Unbound.
- **IP compartilhado (keepalived):** `listen_automatic = 53` escuta em cada IP da máquina e abre sozinho os que aparecerem depois.

## Instalação

Funciona em Linux com systemd (Debian, Ubuntu, Armbian…), em x86_64, ARM 64 e ARM 32 bits.
O script descobre o processador, baixa o pacote certo, confere o sha256, instala e inicia.

**TV box de teste** na rede local (porta 53):
```sh
curl -fsSL https://raw.githubusercontent.com/weversom3-sketch/revolution-dns/main/instalar.sh | sudo sh -s tvbox
```

**No lugar do Unbound** de uma máquina (porta 53). Leia antes o aviso do começo:
```sh
curl -fsSL https://raw.githubusercontent.com/weversom3-sketch/revolution-dns/main/instalar.sh | sudo sh -s producao
```
Lê do próprio Unbound as redes liberadas (`access-control ... allow`), o socket do dnstap,
serve-expired, prefetch, minimal-responses e rrset-roundrobin, e monta `/etc/revolution-dns/config.toml`.
Depois pergunta se pode trocar. A troca (`revolution-dns-trocar`) para o Unbound, liga o Revolution DNS,
confere se ele resolve nomes e, se não resolver em 30 segundos, religa o Unbound sozinho.
Para voltar a qualquer momento: `sudo revolution-dns-voltar-unbound`. O Unbound continua instalado.
Se algum sistema lê `unbound-control stats`, um atalho em `/usr/local/sbin/unbound-control` responde
no mesmo formato enquanto o Revolution DNS estiver no lugar.

**Ao lado do Unbound** (porta 5300, sem mexer nele). É o jeito de experimentar:
```sh
curl -fsSL https://raw.githubusercontent.com/weversom3-sketch/revolution-dns/main/instalar.sh | sudo sh -s servidor
```
No servidor, depois coloque as faixas dos clientes em `/etc/revolution-dns/config.toml` e rode `systemctl restart revolution-dns`.

Se o repositório estiver privado, o GitHub pede um token: crie um em
Settings > Developer settings > Fine-grained tokens, só com leitura de Contents deste repositório, e rode:
```sh
export GITHUB_TOKEN=seu_token
curl -fsSL -H "Authorization: token $GITHUB_TOKEN" https://raw.githubusercontent.com/weversom3-sketch/revolution-dns/main/instalar.sh | sudo -E sh -s tvbox
```

Na TV box, se a porta 53 estiver com o systemd-resolved (o DNS interno do Armbian/Ubuntu),
o instalador pergunta se pode liberar. Ele desliga só essa parte do resolved e aponta o
`/etc/resolv.conf` para os DNS da sua rede, então a TV box continua com internet.
Para responder sim sem pergunta, use `sudo REVDNS_LIBERAR_53=1 sh -s tvbox` no comando.

Remover (desfaz também a mudança no systemd-resolved): `sudo revolution-dns-desinstalar`.

Os pacotes ficam em `dist/`, um por processador, com um programa estático que não precisa de mais nada. Instalação à mão e
detalhes em [`deploy/LEIA-ME.md`](deploy/LEIA-ME.md).

## Configuração

Tudo num arquivo só; o exemplo comentado é o [`config.example.toml`](config.example.toml). O essencial:

```toml
listen = ["0.0.0.0:53"]

[acl]
allow = ["100.64.0.0/10"]   # as redes dos seus clientes

[cache]
max_entries = 100000
serve_expired = true
prefetch = true
```

Para conferir um arquivo sem ligar o DNS: `revolution-dns validar config.toml`.

Depois de mudar só as redes ou os bloqueios: `systemctl reload revolution-dns` (não reinicia nem esvazia o cache). As outras opções pedem `restart`.

## Pelo painel do System Revolution

O painel instala, configura e atualiza este DNS (Administração → DNS), sem SSH. Ele usa os pacotes de `dist/`. Para uma versão
nova chegar lá: aumente a versão no `Cargo.toml`, rode `deploy/empacotar.sh`, junte tudo no ramo `main` e, na pasta do
`system-revolution`, use `tools/componente.sh dns` e `./update.sh --dns`. Cada servidor só muda quando alguém clica em atualizar.

## Compilar e testar

```bash
cargo build --release
./target/release/revolution-dns config.toml
dig @127.0.0.1 -p 5353 exemplo.com.br

cargo test                                    # 60 testes, sem internet
cargo test --test internet -- --ignored       # 3 testes com sites de verdade
sh deploy/empacotar.sh                        # pacotes para x86_64, ARM 64 e ARM 32 bits
```

## Por dentro

| Arquivo | O que tem |
|---|---|
| `src/motor/mod.rs` | O motor: caminho da raiz até a resposta, delegações, validação pela cadeia de DS |
| `src/motor/rede.rs` | Uma pergunta a um servidor (UDP, TCP, EDNS) e a escolha de por qual começar |
| `src/motor/prova.rs` | Assinaturas e provas de que algo não existe (NSEC e NSEC3) |
| `src/server.rs` | Atendimento UDP e TCP, regras de resposta |
| `src/cache.rs`, `src/compacto.rs` | Cache das respostas, guardadas em bytes |
| `src/acl.rs`, `src/blocklist.rs` | Quem pode consultar e o que é bloqueado |
| `src/metrics.rs`, `src/dnstap.rs` | Estatísticas e registro das respostas |

O formato das mensagens DNS e a criptografia vêm da [hickory-proto](https://github.com/hickory-dns/hickory-dns) e da
[ring](https://github.com/briansmith/ring). Criptografia não se escreve em casa.

## O que falta

1. Uma semana seguida sem falhar mais que o Unbound.
   Ainda não tem: `aggressive-nsec` e `prefetch-key`. A minimização de nome não é feita: o nome inteiro vai a cada servidor do caminho.
2. Testes automáticos com zonas assinadas de mentira, para a validação inteira rodar sem internet.
3. Limite de consultas por cliente (proteção contra cliente infectado).
4. Vários sockets UDP na mesma porta (`SO_REUSEPORT`) para usar todos os núcleos em pico (o buffer UDP já foi aumentado).
5. Serviço systemd rodando sem root (`CAP_NET_BIND_SERVICE`).

O que mudou em cada versão está no [`CHANGELOG.md`](CHANGELOG.md).
