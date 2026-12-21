#!/bin/sh
# Instala o Revolution DNS.
# Uso, como root, dentro da pasta extraída:
#   sh instalar.sh          -> servidor, ao lado do Unbound (porta 5300)
#   sh instalar.sh tvbox    -> TV box de teste na rede local (porta 53)
#   sh instalar.sh producao -> no lugar do Unbound desta máquina (porta 53), lendo
#                              redes, dnstap e opções do próprio Unbound; pergunta antes de trocar
# Não sobrescreve configuração existente e NÃO inicia o serviço sozinho.
set -eu
RESOLV_CONF=${REVDNS_RESOLV_CONF:-/etc/resolv.conf}
RESOLVED_D=${REVDNS_RESOLVED_D:-/etc/systemd/resolved.conf.d}
RUN_RESOLV=${REVDNS_RUN_RESOLV:-/run/systemd/resolve/resolv.conf}

[ "$(id -u)" -eq 0 ] || { echo "Rode como root (sudo sh instalar.sh)."; exit 1; }
cd "$(dirname "$0")"
[ -f ./revolution-dns ] || { echo "Binário revolution-dns não encontrado nesta pasta."; exit 1; }
command -v systemctl >/dev/null || { echo "Este script precisa de systemd."; exit 1; }

MODO=${1:-servidor}
case "$MODO" in
  servidor) CONF=config.lado-a-lado.toml; PORTA=5300 ;;
  tvbox)    CONF=config.tvbox.toml;       PORTA=53 ;;
  producao) CONF=;                        PORTA=53 ;;
  *) echo "Modo desconhecido: $MODO (use 'servidor', 'tvbox' ou 'producao')"; exit 1 ;;
esac

if ./revolution-dns stats 127.0.0.1:1 >/dev/null 2>&1; [ $? -gt 1 ]; then
  echo "Este programa não roda neste processador ($(uname -m)). Use o pacote certo:"
  echo "  x86_64 -> linux-x86_64 | aarch64 -> linux-arm64 | armv7l -> linux-armv7"; exit 1
fi

# Instalação antiga, de quando o projeto se chamava dns-recursivo:
# para o serviço antigo (para não ficarem dois na porta 53) e leva a configuração para o novo nome.
if [ -f /etc/systemd/system/dns-recursivo.service ] || [ -d /etc/dns-recursivo ]; then
  echo "Encontrei a instalação antiga (dns-recursivo). Vou trocar pelo Revolution DNS e manter a sua configuração."
  systemctl disable --now dns-recursivo >/dev/null 2>&1 || true
  mkdir -p /etc/revolution-dns
  for f in config.toml bloqueados.txt dominios-teste.txt resolv.conf.link-original resolv.conf.original; do
    if [ -f "/etc/dns-recursivo/$f" ] && [ ! -f "/etc/revolution-dns/$f" ]; then
      cp -p "/etc/dns-recursivo/$f" "/etc/revolution-dns/$f"
    fi
  done
  if [ -f /etc/revolution-dns/config.toml ]; then
    sed -i 's#/etc/dns-recursivo/#/etc/revolution-dns/#g' /etc/revolution-dns/config.toml
  fi
  if [ -f "$RESOLVED_D/dns-recursivo.conf" ]; then
    mv "$RESOLVED_D/dns-recursivo.conf" "$RESOLVED_D/revolution-dns.conf"
  fi
  rm -f /etc/systemd/system/dns-recursivo.service /usr/local/bin/dns-recursivo \
        /usr/local/bin/dns-recursivo-comparar /usr/local/bin/dns-recursivo-desinstalar
  systemctl daemon-reload
  if id dnsrec >/dev/null 2>&1; then userdel dnsrec 2>/dev/null || true; fi
  if [ -d /etc/dns-recursivo ]; then
    rm -rf /etc/dns-recursivo.antigo
    mv /etc/dns-recursivo /etc/dns-recursivo.antigo
    echo "Cópia da configuração antiga guardada em /etc/dns-recursivo.antigo."
  fi
  echo "Instalação antiga trocada."
fi

# Quem está usando a porta (UDP ou TCP)?
ocupantes() { ss -Hlntup "sport = :$PORTA" 2>/dev/null || ss -lntup 2>/dev/null | grep ":$PORTA " || true; }

# Desliga só o "stub" do systemd-resolved (127.0.0.53/54 na porta 53).
# A TV box continua com internet: o resolv.conf passa a usar os DNS que o resolved recebeu da rede.
# O desinstalar.sh desfaz isto.
liberar_stub() {
  mkdir -p "$RESOLVED_D" /etc/revolution-dns
  printf '[Resolve]\nDNSStubListener=no\n' > "$RESOLVED_D/revolution-dns.conf"
  if grep -q '^nameserver 127\.0\.0\.53' "$RESOLV_CONF" 2>/dev/null; then
    if [ -L "$RESOLV_CONF" ]; then
      readlink "$RESOLV_CONF" > /etc/revolution-dns/resolv.conf.link-original
    else
      cp -p "$RESOLV_CONF" /etc/revolution-dns/resolv.conf.original
    fi
    TROCAR_RESOLV=1
  fi
  systemctl restart systemd-resolved
  sleep 1
  if [ "${TROCAR_RESOLV:-}" = 1 ] && [ -s "$RUN_RESOLV" ]; then
    ln -sf "$RUN_RESOLV" "$RESOLV_CONF"
  fi
}

# ---------- modo producao: scripts da máquina que conferem o serviço "unbound" ----------
# Teste de saúde do keepalived, coleta do painel etc. costumam fazer
# "systemctl is-active -q unbound". Para eles aceitarem também o Revolution DNS,
# sem ninguém mexer à mão, troca só as formas seguras
#   systemctl is-active -q unbound || ...      e      if systemctl is-active -q unbound; then
# por "unbound || revolution-dns". Guarda uma cópia (.antes-revolution-dns) e
# não mexe em linha que já cita o revolution-dns. Com o Unbound de volta, continuam valendo.
ajustar_scripts_unbound() {
  for f in /usr/local/sbin/* /usr/local/bin/* /etc/keepalived/*; do
    [ -f "$f" ] && [ ! -L "$f" ] || continue
    case "$f" in *.antes-revolution-dns|/usr/local/sbin/unbound-control|/usr/local/bin/revolution-dns*) continue ;; esac
    head -c 2 "$f" 2>/dev/null | grep -q '#!' || continue
    grep -q 'systemctl is-active -q unbound' "$f" || continue
    novo=$(mktemp)
    sed -e '/revolution-dns/b' \
        -e 's/^\([[:space:]]*\)systemctl is-active -q unbound ||/\1{ systemctl is-active -q unbound || systemctl is-active -q revolution-dns; } ||/' \
        -e 's/^\([[:space:]]*\)if systemctl is-active -q unbound; then/\1if systemctl is-active -q unbound || systemctl is-active -q revolution-dns; then/' \
        "$f" > "$novo"
    if cmp -s "$f" "$novo"; then rm -f "$novo"; continue; fi
    if sh -n "$novo" 2>/dev/null; then
      [ -e "$f.antes-revolution-dns" ] || cp -p "$f" "$f.antes-revolution-dns"
      cat "$novo" > "$f"
      echo "Ajustado para aceitar o Revolution DNS: $f (cópia em $f.antes-revolution-dns)"
    fi
    rm -f "$novo"
  done
}

# ---------- modo producao: lê a configuração do Unbound desta máquina ----------
UB_DIR=${REVDNS_UNBOUND_DIR:-/etc/unbound}
ub_fontes() { ls "$UB_DIR/unbound.conf" "$UB_DIR"/unbound.conf.d/*.conf 2>/dev/null || true; }
# Último valor de uma opção do Unbound (sem comentários e sem aspas).
ub_valor() {
  F=$(ub_fontes); [ -n "$F" ] || return 0
  # shellcheck disable=SC2086
  sed 's/#.*//' $F | awk -v k="$1:" '$1==k {v=$2} END {gsub(/"/,"",v); print v}'
}
ub_sim() { case "$(ub_valor "$1")" in yes) echo true ;; *) echo false ;; esac; }

gerar_config_producao() {
  F=$(ub_fontes)
  [ -n "$F" ] || { echo "Não achei a configuração do Unbound em $UB_DIR."; exit 1; }
  # shellcheck disable=SC2086
  REDES=$(sed 's/#.*//' $F | awk '$1=="access-control:" && ($3=="allow" || $3=="allow_snoop" || $3=="allow_setrd" || $3=="allow_cookie") {print $2}' | awk '!v[$0]++')
  [ -n "$REDES" ] || { echo "Não achei nenhuma rede liberada (access-control ... allow) no Unbound."; exit 1; }
  PORTA_UB=$(ub_valor port); PORTA_UB=${PORTA_UB:-53}
  SE_TTL=$(ub_valor serve-expired-ttl); SE_TTL=${SE_TTL:-86400}
  SE_TO=$(ub_valor serve-expired-client-timeout); SE_TO=${SE_TO:-1800}
  MAXTTL=$(ub_valor cache-max-ttl); MAXTTL=${MAXTTL:-86400}
  MINTTL=$(ub_valor cache-min-ttl); MINTTL=${MINTTL:-0}
  case "$(ub_valor module-config)" in *validator*) DNSSEC=true ;; *) DNSSEC=false ;; esac
  DT_SOCK=""
  [ "$(ub_valor dnstap-enable)" = yes ] && [ "$(ub_valor dnstap-log-client-response-messages)" = yes ] && DT_SOCK=$(ub_valor dnstap-socket-path)
  echo "# Gerado em $(date '+%d/%m/%Y %H:%M') a partir da configuração do Unbound desta máquina."
  echo "# Escuta em cada IP da máquina e responde pelo mesmo IP (interface-automatic)."
  echo "listen_automatic = $PORTA_UB"
  echo "stats_listen = \"127.0.0.1:9153\""
  echo
  echo "[acl]"
  echo "# Redes com 'allow' no access-control do Unbound. As demais recebem REFUSED."
  echo "allow = ["
  echo "$REDES" | while read -r r; do echo "  \"$r\","; done
  echo "]"
  echo
  echo "[cache]"
  echo "max_entries = 300000"
  echo "min_ttl = $MINTTL"
  echo "max_ttl = $MAXTTL"
  echo "negative_max_ttl = 300"
  echo "serve_expired = $(ub_sim serve-expired)"
  echo "serve_expired_ttl = $SE_TTL"
  echo "serve_expired_client_timeout_ms = $SE_TO"
  echo "prefetch = $(ub_sim prefetch)"
  echo
  echo "[recursor]"
  echo "dnssec = $DNSSEC"
  echo "# IPv6 até os servidores lá fora: \"auto\" confere a cada 30 s e, se não sair, usa só IPv4."
  echo "ipv6 = \"auto\""
  echo "# Sem DNSSEC, como o domain-insecure do Unbound (os dele vêm junto)."
  echo "# ovscdns.com: CDN da Tencent (Kwai) com servidor fora do padrão."
  echo "dominios_inseguros = ["
  { echo "ovscdns.com"; sed 's/#.*//' $F | awk '$1=="domain-insecure:" {gsub(/"/,"",$2); sub(/\.$/,"",$2); print $2}'; } | awk '!v[$0]++' | while read -r d; do echo "  \"$d\","; done
  echo "]"
  echo
  echo "[respostas]"
  echo "minimas = $(ub_sim minimal-responses)"
  echo "rodizio = $(ub_sim rrset-roundrobin)"
  echo
  echo "[blocklist]"
  echo "file = \"/etc/revolution-dns/bloqueados.txt\""
  echo
  echo "[limits]"
  echo "resolve_timeout_secs = 10"
  echo "max_tcp_connections = 1024"
  echo "max_inflight_udp = 8000"
  if [ -n "$DT_SOCK" ]; then
    echo
    echo "[dnstap]"
    echo "# Mesmo leitor do Unbound (dnstap-socket-path), só as respostas aos clientes."
    echo "socket = \"$DT_SOCK\""
  fi
}

TEM_UNBOUND=nao
systemctl cat unbound >/dev/null 2>&1 && TEM_UNBOUND=sim

if [ "$MODO" = producao ] && [ "$TEM_UNBOUND" = sim ]; then
  # A porta 53 está com o Unbound de propósito: a troca é feita depois, com revolution-dns-trocar.
  OCUP=""
else
  OCUP=$(ocupantes)
fi
if [ -n "$OCUP" ]; then
  if [ "$PORTA" = 53 ] && echo "$OCUP" | grep -q systemd-resolve && ! echo "$OCUP" | grep -vq systemd-resolve; then
    echo "A porta 53 está com o systemd-resolved (o DNS interno do sistema, em 127.0.0.53)."
    echo "Para o DNS de teste usar a porta 53, é preciso desligar só essa parte dele."
    echo "A internet da TV box continua funcionando, e o desinstalar.sh desfaz a mudança."
    LIBERAR=nao
    if [ "${REVDNS_LIBERAR_53:-}" = 1 ]; then
      LIBERAR=sim
    elif ( : < /dev/tty ) 2>/dev/null; then
      printf 'Liberar a porta 53 agora? [S/n] ' > /dev/tty
      read -r RESP < /dev/tty || RESP=n
      case "$RESP" in n|N|nao|não|Nao|Não) ;; *) LIBERAR=sim ;; esac
    fi
    if [ "$LIBERAR" = sim ]; then
      liberar_stub
      if [ -n "$(ocupantes)" ]; then
        echo "A porta 53 continua ocupada:"; ocupantes; exit 1
      fi
      echo "Porta 53 liberada."
    else
      cat <<'DICA'
Nada foi mudado. Para liberar sem perguntar, rode o comando de instalação de novo
com REVDNS_LIBERAR_53=1, por exemplo:
  curl -fsSL https://raw.githubusercontent.com/weversom3-sketch/revolution-dns/main/instalar.sh | sudo REVDNS_LIBERAR_53=1 sh -s tvbox
DICA
      exit 1
    fi
  else
    echo "A porta $PORTA já está em uso por outro programa:"; echo "$OCUP"
    echo "Pare esse programa ou mude 'listen' na configuração."
    exit 1
  fi
fi

id revdns >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin revdns

install -m 0755 ./revolution-dns /usr/local/bin/revolution-dns
install -d -m 0755 /etc/revolution-dns
if [ -f /etc/revolution-dns/config.toml ]; then
  echo "Mantive a configuração existente em /etc/revolution-dns/config.toml"
elif [ "$MODO" = producao ]; then
  gerar_config_producao > /etc/revolution-dns/config.toml.novo
  if ./revolution-dns validar /etc/revolution-dns/config.toml.novo; then
    mv /etc/revolution-dns/config.toml.novo /etc/revolution-dns/config.toml
    echo "Configuração criada a partir do Unbound: /etc/revolution-dns/config.toml"
  else
    echo "A configuração gerada não ficou válida; deixei em /etc/revolution-dns/config.toml.novo."; exit 1
  fi
else
  install -m 0644 "./$CONF" /etc/revolution-dns/config.toml
fi
[ -f /etc/revolution-dns/bloqueados.txt ] || printf '# um domínio por linha\n' > /etc/revolution-dns/bloqueados.txt
install -m 0644 ./revolution-dns.service /etc/systemd/system/revolution-dns.service

if [ "$MODO" = producao ]; then
  # Roda com o mesmo usuário do Unbound, para ter a mesma permissão no socket do dnstap.
  install -d -m 0755 /etc/systemd/system/revolution-dns.service.d
  {
    echo "[Service]"
    if id unbound >/dev/null 2>&1; then echo "User=unbound"; echo "Group=unbound"; fi
    DTDIR=$(sed -n 's/^socket = "\(.*\)"/\1/p' /etc/revolution-dns/config.toml | head -1)
    [ -n "$DTDIR" ] && echo "ReadWritePaths=-$(dirname "$DTDIR")"
  } > /etc/systemd/system/revolution-dns.service.d/producao.conf
  install -m 0755 ./trocar.sh /usr/local/bin/revolution-dns-trocar
  install -m 0755 ./voltar-unbound.sh /usr/local/bin/revolution-dns-voltar-unbound
  if [ -x /usr/sbin/unbound-control ]; then
    install -d -m 0755 /usr/local/sbin
    install -m 0755 ./unbound-control-compat.sh /usr/local/sbin/unbound-control
  fi
  ajustar_scripts_unbound
  systemctl daemon-reload
  # Não liga sozinho: quem liga é o revolution-dns-trocar, depois de parar o Unbound.
  systemctl disable revolution-dns >/dev/null 2>&1 || true
  echo
  echo "Revolution DNS instalado, ainda desligado. O Unbound continua atendendo."
  echo "Redes liberadas (copiadas do Unbound):"
  sed -n '/^allow = \[/,/^\]/p' /etc/revolution-dns/config.toml | sed '1d;$d'
  grep -q '^\[dnstap\]' /etc/revolution-dns/config.toml && echo "dnstap: $(sed -n 's/^socket = "\(.*\)"/\1/p' /etc/revolution-dns/config.toml)"
  echo
  TROCAR=nao
  if [ "${REVDNS_TROCAR:-}" = 1 ]; then
    TROCAR=sim
  elif ( : < /dev/tty ) 2>/dev/null; then
    printf 'Trocar o Unbound pelo Revolution DNS agora? Se ele não resolver, o Unbound volta sozinho. [s/N] ' > /dev/tty
    read -r RESP < /dev/tty || RESP=n
    case "$RESP" in s|S|sim|Sim) TROCAR=sim ;; esac
  fi
  if [ "$TROCAR" = sim ]; then
    exec /usr/local/bin/revolution-dns-trocar
  fi
  echo "Quando quiser trocar:      sudo revolution-dns-trocar"
  echo "Para voltar ao Unbound:    sudo revolution-dns-voltar-unbound"
  exit 0
fi

systemctl daemon-reload
systemctl enable revolution-dns >/dev/null 2>&1 || true

[ -n "${REVDNS_ONLINE:-}" ] && { echo "Instalado. Iniciando..."; exit 0; }

cat <<MSG

Instalado. Próximos passos:
  1. Confira as faixas permitidas:    nano /etc/revolution-dns/config.toml
  2. Inicie:                          systemctl start revolution-dns
  3. Veja se subiu:                   systemctl status revolution-dns
  4. Teste:                           dig @127.0.0.1 -p $PORTA registro.br
  5. Compare com o Unbound:           sh comparar.sh dominios-teste.txt IP_DO_UNBOUND 53 127.0.0.1 $PORTA
  6. Estatísticas (formato Unbound):  revolution-dns stats 127.0.0.1:9153

Para remover tudo:                    sh desinstalar.sh
MSG
