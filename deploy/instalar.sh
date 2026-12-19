#!/bin/sh
# Instala o DNS recursivo.
# Uso, como root, dentro da pasta extraída:
#   sh instalar.sh          -> servidor, ao lado do Unbound (porta 5300)
#   sh instalar.sh tvbox    -> TV box de teste na rede local (porta 53)
# Não sobrescreve configuração existente e NÃO inicia o serviço sozinho.
set -eu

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

if ss -lun 2>/dev/null | grep -q ":$PORTA "; then
  echo "A porta UDP $PORTA já está em uso:"; ss -lunp 2>/dev/null | grep ":$PORTA " || true
  if [ "$PORTA" = 53 ] && ss -lun 2>/dev/null | grep -q '127.0.0.53:53'; then
    cat <<'DICA'

É o systemd-resolved. Para liberar a porta 53:
  mkdir -p /etc/systemd/resolved.conf.d
  printf '[Resolve]\nDNSStubListener=no\n' > /etc/systemd/resolved.conf.d/sem-stub.conf
  systemctl restart systemd-resolved
Depois rode este script de novo.
DICA
  fi
  exit 1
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
