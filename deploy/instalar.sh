#!/bin/sh
# Instala o Revolution DNS.
# Uso, como root, dentro da pasta extraída:
#   sh instalar.sh          -> servidor, ao lado do Unbound (porta 5300)
#   sh instalar.sh tvbox    -> TV box de teste na rede local (porta 53)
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
  *) echo "Modo desconhecido: $MODO (use 'servidor' ou 'tvbox')"; exit 1 ;;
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

OCUP=$(ocupantes)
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
else
  install -m 0644 "./$CONF" /etc/revolution-dns/config.toml
fi
[ -f /etc/revolution-dns/bloqueados.txt ] || printf '# um domínio por linha\n' > /etc/revolution-dns/bloqueados.txt
install -m 0644 ./revolution-dns.service /etc/systemd/system/revolution-dns.service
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
