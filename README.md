# Revolution DNS

Resolvedor DNS recursivo para os clientes do provedor. Usa as bibliotecas do
[Hickory DNS](https://github.com/hickory-dns/hickory-dns) 0.26 para o protocolo e a
recursão a partir dos servidores raiz; o código próprio cuida do que é do provedor.

## Instalação rápida (um comando)

Funciona em Linux com systemd (Debian, Ubuntu, Armbian…), em x86_64, ARM 64 e ARM 32 bits.
O script descobre o processador, baixa o pacote certo, confere o sha256, instala e inicia.

TV box de teste na rede local (porta 53):
```sh
curl -fsSL https://raw.githubusercontent.com/weversom3-sketch/revolution-dns/main/instalar.sh | sudo sh -s tvbox
```

No lugar do Unbound de uma máquina (porta 53):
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

Servidor, ao lado do Unbound (porta 5300, sem mexer no Unbound):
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

## O que faz

- **Recursão própria:** parte dos 13 servidores raiz, sem depender de Google ou Cloudflare.
- **Controle de acesso (ACL):** só as redes em `[acl] allow` recebem resposta; o resto recebe REFUSED. Isso evita virar resolvedor aberto.
- **Cache próprio:** respostas positivas e negativas (NXDOMAIN/NODATA), TTL mínimo/máximo, limite de entradas.
- **Consultas iguais simultâneas viram uma só** ida à internet.
- **dnstap:** manda cada resposta dada aos clientes para um leitor dnstap (socket Unix, Frame Streams bidirecional), com os mesmos campos do Unbound (`dnstap-log-client-response-messages`). Conferido com o leitor `dnstap` padrão.
- **serve-expired e prefetch:** como no Unbound; se a internet falhar, entrega a resposta vencida (TTL 30) por até `serve_expired_ttl`, e renova sozinho os nomes perto de vencer.
- **Responde pelo IP certo:** `listen_automatic = 53` escuta em cada IP da máquina, um a um (como o `interface-automatic`), e abre sozinho IPs que aparecerem depois.
- **minimal-responses e rrset-roundrobin:** seção `[respostas]`.
- **Lista de bloqueio:** arquivo com um domínio por linha (ex.: ordens judiciais/Anatel); bloqueia também os subdomínios e responde NXDOMAIN.
- **DNSSEC:** validação ligada por padrão (resposta forjada vira SERVFAIL).
- **Proteções:** ANY respondido com NOTIMP (RFC 8482), AXFR/IXFR recusados, UDP limitado a 1232 bytes com TC=1 para o cliente repetir por TCP, limite de conexões TCP e de consultas em andamento.
- **Estatísticas no formato do Unbound:** `revolution-dns stats` imprime as mesmas chaves do `unbound-control stats_noreset` (`total.num.queries`, `total.num.cachehits`, `num.answer.rcode.NXDOMAIN`…). Também há `/stats` (JSON) e `/unbound` por HTTP. Tudo desligado se `stats_listen` não for configurado.

## Como rodar

```bash
cargo build --release
cp config.example.toml config.toml   # ajuste listen e [acl] allow
./target/release/revolution-dns config.toml
dig @127.0.0.1 -p 5353 exemplo.com.br

# estatísticas (precisa de stats_listen no config)
./target/release/revolution-dns stats 127.0.0.1:9153
```

Observação: se a pasta do código estiver num disco montado com `noexec`,
use `CARGO_TARGET_DIR=/outro/lugar cargo build`.

## Testes

```bash
cargo test                                         # 33 testes (unidade + ponta a ponta)
cargo run --release --example carga -- 50 4000 5000  # carga local com cache
```

Os testes de ponta a ponta sobem o servidor de verdade em 127.0.0.1 (UDP e TCP)
com um resolvedor falso no lugar da internet: cache, ACL, bloqueio, NXDOMAIN com
SOA, truncamento UDP→TCP, ANY/AXFR, consultas simultâneas, tempo esgotado e pacote inválido.

Carga local (4 núcleos, binário estático, só respostas do cache): cerca de 46 mil
consultas por segundo, latência p50 0,6 ms e p99 1,3 ms, com 0,4% sem resposta no pico.

## Instalação no servidor

Os pacotes prontos ficam em `dist/`, um por processador (x86_64, ARM 64 e ARM 32 bits para TV box).
O programa é estático, não precisa de Rust. No servidor ele fica na porta 5300, **ao lado do Unbound**;
na TV box de teste, na porta 53 da rede local. Veja `deploy/LEIA-ME.md`.

Para gerar o pacote de novo: `sh deploy/empacotar.sh` (os requisitos estão no começo do script).

## Organização

| Arquivo | O que tem |
|---|---|
| `src/server.rs` | Servidor UDP/TCP, regras de resposta, junção de consultas iguais |
| `src/upstream.rs` | Recursor do Hickory (`hickory-resolver`, feature `recursor`) e lista dos servidores raiz |
| `src/cache.rs` | Cache próprio com TTL e limite |
| `src/acl.rs` | Quem pode consultar |
| `src/blocklist.rs` | Domínios bloqueados |
| `src/metrics.rs` | Contadores, formato Unbound, JSON e HTTP |
| `src/config.rs` | Arquivo de configuração |

## Segurança

- 0.1.1 (19/12/2026): Hickory atualizado de 0.25.2 para 0.26.4. A 0.25 tinha a falha
  RUSTSEC-2026-0118 / RUSTSEC-2026-0120 (validação NSEC3 do DNSSEC entrava em laço sem fim
  até esgotar a memória; derrubava o DNS com uma resposta montada). `lru` atualizado para 0.19
  (avisos RUSTSEC-2026-0002 e RUSTSEC-2026-0253). `cargo audit` sem pendências.
- Configuração (21/12/2026, sem versão nova): `dominios_inseguros` do exemplo e do instalador ganha a CDN da Tencent inteira (`ovscdns.net`, `dnsv1.com`, `dnsv1.com.cn`, `apdcdn.com`, `myqcloud.com`, além de `ovscdns.com`). Os vídeos e imagens do Kwai (`tx-br-cdn.kwai.net`, `ap4r.com`, `yximgs.com`) davam SERVFAIL; nas TV box o SERVFAIL caiu de ~5% para ~0,5%.
- 0.4.4 (21/12/2026): zonas com TTL 0 em tudo (`sicoob.com.br`: NS, SOA e respostas). Cada consulta refazia a delegação inteira (umas 15 perguntas em sequência, ~300 ms; uma perdida e passava de 10 s, SERVFAIL; reclamação do app do Sicoob). O cache interno do recursor guarda a delegação (NS e "não há NS aqui") por no mínimo 60 s: agora é uma pergunta só, ao servidor da zona (~20 ms daqui). A resposta continua com TTL 0 para o cliente. Com `serve_expired`, a resposta de TTL 0 fica guardada como vencida e é entregue se a nova falhar ou demorar mais que `serve_expired_client_timeout_ms` (como o Unbound).
- 0.4.3 (21/12/2026): zona sem DNSSEC provada pela cadeia de DS, como o Unbound. A biblioteca marcava como forjado (bogus) tudo de zonas cujos servidores não respondem o NS do próprio nome (CDN da Tencent: `ovscdns.com`, `apdcdn.com`, `myqcloud.com`; `cortahewt.com`, `d.sardine.ai`, `pumpkin.uverse.iponweb.net`), e a resposta virava SERVFAIL (cerca de 1,5% nas TV box, quase tudo nome válido). Agora, quando o pai assinado prova que não há DS e o nome tem SOA próprio, a zona vale como insegura (guardado 1 h; a falta de prova, 1 min). Negativa nessas zonas sai como resposta comum; NXDOMAIN só quando é do próprio nome pedido (a Tencent diz NXDOMAIN para `sched.ovscdns.com`, que tem nomes abaixo, e o AAAA virava SERVFAIL). DNSSEC quebrado de verdade (`dnssec-failed.org`, `rhybar.cz`) continua SERVFAIL. Teste pela internet: `cargo test --test internet -- --ignored`.
- 0.4.2 (21/12/2026): `limite_recursao` no `[recursor]`, padrão 64 (a biblioteca usava 24). Nomes com cadeia longa de apelidos, como os do SharePoint/OneDrive empresarial (`microsoft.sharepoint.com`: 5 CNAME em 3 zonas, nomes de até 11 partes), davam SERVFAIL "recursion depth exceeded".
- 0.4.1 (21/12/2026): o `revolution-dns-trocar` ajusta antes de cada troca os scripts que conferem o serviço `unbound` (teste de saúde do keepalived, coleta do painel), também disponível como `revolution-dns-ajustar-scripts`; sem isso, numa máquina instalada com versão antiga, o keepalived ficava em falha depois da troca. No modo `producao`, o instalador põe limite de memória no serviço (metade da memória; 40% para apertar) e usa `record_cache_size = 20000` em máquinas com menos de 2 GB.
- 0.4.0 (21/12/2026): IPv6 `"auto"` (sem saída por IPv6, usa só IPv4; antes, partindo do zero, quase tudo virava SERVFAIL); minimização de nome relaxada como o Unbound (test-ipv6.com); apelido (CNAME) assinado com destino sem o tipo pedido não dá mais SERVFAIL (www.bb.com.br, www.taboola.com, www.epicgames.com em AAAA/HTTPS); `dominios_inseguros` como o domain-insecure do Unbound (ovscdns.com, CDN do Kwai/ap4r.com); caches internos da Hickory limitados pelo `record_cache_size` (padrão 50.000), inclusive o de validação DNSSEC, que era 1.048.576 fixo e fazia a memória da TV box só subir.
- 0.3.3 (20/12/2026): no modo `producao`, o instalador ajusta sozinho os scripts da máquina que conferem `systemctl is-active -q unbound` (teste de saúde do keepalived, coleta do painel) para aceitarem também o Revolution DNS, com cópia `.antes-revolution-dns`.
- 0.3.2 (20/12/2026): resposta com assinatura DNSSEC quebrada (bogus) vira SERVFAIL, como no Unbound; registro inválido na seção de autoridade sai da resposta.
- 0.3.1 (19/12/2026): bit AD nas respostas validadas pelo DNSSEC (quando o cliente pede, como o Unbound); `listen_automatic` confere os IPs a cada segundo, para atender logo o IP compartilhado do keepalived; a troca reinicia o serviço.
- 0.3.0 (19/12/2026): dnstap, serve-expired, prefetch, `listen_automatic`, respostas mínimas e rodízio, modo `producao` com troca e volta para o Unbound.
- 0.2.0 (19/12/2026): projeto renomeado para Revolution DNS (programa `revolution-dns`, serviço, comandos e pastas). O instalador troca uma instalação antiga `dns-recursivo` pela nova e mantém a configuração.
- 0.1.2 (19/12/2026): o instalador da TV box libera a porta 53 do systemd-resolved (pergunta antes).
- Para conferir de novo: `cargo install cargo-audit && cargo audit`.

## O que falta para produção

1. Testar a recursão real contra a internet e comparar respostas com o Unbound (o ambiente onde foi escrito não tem acesso à porta 53).
   Ainda não tem: `aggressive-nsec` (o recursor do Hickory não faz) e `prefetch-key`. `qname-minimisation` é feito pelo Hickory (modo estrito).
2. O recursor do Hickory é recente: rodar em paralelo com o Unbound antes de trocar.
3. Limite de consultas por cliente (proteção contra cliente infectado).
4. Vários sockets UDP na mesma porta (`SO_REUSEPORT`) para usar todos os núcleos em pico (o buffer UDP já foi aumentado).
5. Pré-busca de nomes populares e "serve-stale" (responder do cache se a internet cair).
6. Marcar AD nas respostas validadas por DNSSEC.
7. Recarregar a lista de bloqueio sem reiniciar.
8. Serviço systemd rodando sem root (`CAP_NET_BIND_SERVICE`).
