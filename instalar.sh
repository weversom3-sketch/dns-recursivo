#!/bin/sh
# Instalação com um comando só (baixa do GitHub, confere e instala).
#
#   TV box na rede local (porta 53):
#     curl -fsSL https://raw.githubusercontent.com/weversom3-sketch/dns-recursivo/main/instalar.sh | sudo sh -s tvbox
#   Servidor, ao lado do Unbound (porta 5300):
#     curl -fsSL https://raw.githubusercontent.com/weversom3-sketch/dns-recursivo/main/instalar.sh | sudo sh -s servidor
#
# Para repositório privado, exporte antes um token de leitura:  GITHUB_TOKEN=... (veja o README)
# Na TV box, se o systemd-resolved ocupar a porta 53, o instalador pergunta se pode liberar.
# Para responder sim sem perguntar: ... | sudo DNSREC_LIBERAR_53=1 sh -s tvbox
set -eu

MODO=${1:-servidor}
VERSAO=0.1.2
REPO=${DNSREC_REPO:-weversom3-sketch/dns-recursivo}
BASE=${DNSREC_BASE:-https://raw.githubusercontent.com/$REPO/main/dist}

[ "$(id -u)" -eq 0 ] || { echo "Rode como root (use sudo)."; exit 1; }
case "$MODO" in servidor|tvbox) ;; *) echo "Use: servidor ou tvbox"; exit 1 ;; esac

case "$(uname -m)" in
  x86_64|amd64)          ARQ=x86_64 ;;
  aarch64|arm64)         ARQ=arm64 ;;
  armv7l|armv7*|armhf)   ARQ=armv7 ;;
  *) echo "Processador $(uname -m) não suportado."; exit 1 ;;
esac

baixar() {
  if command -v curl >/dev/null; then
    if [ -n "${GITHUB_TOKEN:-}" ]; then curl -fsSL -H "Authorization: token $GITHUB_TOKEN" -o "$2" "$1"
    else curl -fsSL -o "$2" "$1"; fi
  elif command -v wget >/dev/null; then
    if [ -n "${GITHUB_TOKEN:-}" ]; then wget -q --header="Authorization: token $GITHUB_TOKEN" -O "$2" "$1"
    else wget -q -O "$2" "$1"; fi
  else
    echo "Instale curl ou wget."; exit 1
  fi
}

PACOTE="dns-recursivo-$VERSAO-linux-$ARQ.tar.gz"
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
echo "Baixando $PACOTE ..."
baixar "$BASE/$PACOTE" "$TMP/$PACOTE" || { echo "Não consegui baixar. Se o repositório for privado, defina GITHUB_TOKEN."; exit 1; }
baixar "$BASE/$PACOTE.sha256" "$TMP/$PACOTE.sha256"
(cd "$TMP" && sha256sum -c "$PACOTE.sha256" >/dev/null) || { echo "O arquivo baixado não confere (sha256). Parei. Se acabou de sair versão nova, o GitHub pode levar até 5 minutos para atualizar a cópia; tente de novo depois."; exit 1; }
echo "Arquivo conferido."

tar xzf "$TMP/$PACOTE" -C "$TMP"
DNSREC_ONLINE=1 sh "$TMP/dns-recursivo-$VERSAO/instalar.sh" "$MODO"

[ "$MODO" = tvbox ] && PORTA=53 || PORTA=5300
systemctl restart dns-recursivo
sleep 2
if systemctl is-active --quiet dns-recursivo; then
  echo
  echo "DNS rodando na porta $PORTA."
  if command -v dig >/dev/null; then
    R=$(dig @127.0.0.1 -p "$PORTA" registro.br +short +time=5 +tries=1 | head -1)
    if [ -n "$R" ]; then echo "Teste: registro.br -> $R"
    else echo "Teste: registro.br sem resposta. Confira se a TV box/servidor acessa a internet na porta 53 (UDP e TCP)."; fi
  else
    echo "Para testar, instale o dig (apt install dnsutils) e rode: dig @127.0.0.1 -p $PORTA registro.br"
  fi
  # Copia o comparador para usar depois
  install -m 0755 "$TMP/dns-recursivo-$VERSAO/comparar.sh" /usr/local/bin/dns-recursivo-comparar
  install -m 0644 "$TMP/dns-recursivo-$VERSAO/dominios-teste.txt" /etc/dns-recursivo/dominios-teste.txt
  install -m 0755 "$TMP/dns-recursivo-$VERSAO/desinstalar.sh" /usr/local/bin/dns-recursivo-desinstalar
  echo "Comparar com o Unbound: dns-recursivo-comparar /etc/dns-recursivo/dominios-teste.txt IP_DO_UNBOUND 53 127.0.0.1 $PORTA"
  echo "Estatísticas:           dns-recursivo stats 127.0.0.1:9153"
  echo "Remover:                sudo dns-recursivo-desinstalar"
else
  echo "O serviço não subiu. Veja: journalctl -u dns-recursivo -n 30"
  exit 1
fi
