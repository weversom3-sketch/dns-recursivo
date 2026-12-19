#!/bin/sh
# Instala o DNS recursivo.
# Uso, como root, dentro da pasta extraída:
#   sh instalar.sh          -> servidor, ao lado do Unbound (porta 5300)
#   sh instalar.sh tvbox    -> TV box de teste na rede local (porta 53)
# Não sobrescreve configuração existente e NÃO inicia o serviço sozinho.
set -eu
RESOLV_CONF=${DNSREC_RESOLV_CONF:-/etc/resolv.conf}
RESOLVED_D=${DNSREC_RESOLVED_D:-/etc/systemd/resolved.conf.d}
RUN_RESOLV=${DNSREC_RUN_RESOLV:-/run/systemd/resolve/resolv.conf}

[ "$(id -u)" -eq 0 ] || { echo "Rode como root (sudo sh instalar.sh)."; exit 1; }
cd "$(dirname "$0")"
[ -f ./dns-recursivo ] || { echo "Binário dns-recursivo não encontrado nesta pasta."; exit 1; }
command -v systemctl >/dev/null || { echo "Este script precisa de systemd."; exit 1; }

MODO=${1:-servidor}
case "$MODO" in
  servidor) CONF=config.lado-a-lado.toml; PORTA=5300 ;;
  tvbox)    CONF=config.tvbox.toml;       PORTA=53 ;;
  *) echo "Modo desconhecido: $MODO (use 'servidor' ou 'tvbox')"; exit 1 ;;
esac

if ./dns-recursivo stats 127.0.0.1:1 >/dev/null 2>&1; [ $? -gt 1 ]; then
  echo "Este programa não roda neste processador ($(uname -m)). Use o pacote certo:"
  echo "  x86_64 -> linux-x86_64 | aarch64 -> linux-arm64 | armv7l -> linux-armv7"; exit 1
fi

# Quem está usando a porta (UDP ou TCP)?
ocupantes() { ss -Hlntup "sport = :$PORTA" 2>/dev/null || ss -lntup 2>/dev/null | grep ":$PORTA " || true; }

# Desliga só o "stub" do systemd-resolved (127.0.0.53/54 na porta 53).
# A TV box continua com internet: o resolv.conf passa a usar os DNS que o resolved recebeu da rede.
# O desinstalar.sh desfaz isto.
liberar_stub() {
  mkdir -p "$RESOLVED_D" /etc/dns-recursivo
  printf '[Resolve]\nDNSStubListener=no\n' > "$RESOLVED_D/dns-recursivo.conf"
  if grep -q '^nameserver 127\.0\.0\.53' "$RESOLV_CONF" 2>/dev/null; then
    if [ -L "$RESOLV_CONF" ]; then
      readlink "$RESOLV_CONF" > /etc/dns-recursivo/resolv.conf.link-original
    else
      cp -p "$RESOLV_CONF" /etc/dns-recursivo/resolv.conf.original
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
    if [ "${DNSREC_LIBERAR_53:-}" = 1 ]; then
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
com DNSREC_LIBERAR_53=1, por exemplo:
  curl -fsSL https://raw.githubusercontent.com/weversom3-sketch/dns-recursivo/main/instalar.sh | sudo DNSREC_LIBERAR_53=1 sh -s tvbox
DICA
      exit 1
    fi
  else
    echo "A porta $PORTA já está em uso por outro programa:"; echo "$OCUP"
    echo "Pare esse programa ou mude 'listen' na configuração."
    exit 1
  fi
fi

id dnsrec >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin dnsrec

install -m 0755 ./dns-recursivo /usr/local/bin/dns-recursivo
install -d -m 0755 /etc/dns-recursivo
if [ -f /etc/dns-recursivo/config.toml ]; then
  echo "Mantive a configuração existente em /etc/dns-recursivo/config.toml"
else
  install -m 0644 "./$CONF" /etc/dns-recursivo/config.toml
fi
[ -f /etc/dns-recursivo/bloqueados.txt ] || printf '# um domínio por linha\n' > /etc/dns-recursivo/bloqueados.txt
install -m 0644 ./dns-recursivo.service /etc/systemd/system/dns-recursivo.service
systemctl daemon-reload
systemctl enable dns-recursivo >/dev/null 2>&1 || true

[ -n "${DNSREC_ONLINE:-}" ] && { echo "Instalado. Iniciando..."; exit 0; }

cat <<MSG

Instalado. Próximos passos:
  1. Confira as faixas permitidas:    nano /etc/dns-recursivo/config.toml
  2. Inicie:                          systemctl start dns-recursivo
  3. Veja se subiu:                   systemctl status dns-recursivo
  4. Teste:                           dig @127.0.0.1 -p $PORTA registro.br
  5. Compare com o Unbound:           sh comparar.sh dominios-teste.txt IP_DO_UNBOUND 53 127.0.0.1 $PORTA
  6. Estatísticas (formato Unbound):  dns-recursivo stats 127.0.0.1:9153

Para remover tudo:                    sh desinstalar.sh
MSG
