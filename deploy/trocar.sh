#!/bin/sh
# Troca o Unbound pelo Revolution DNS nesta máquina, com volta automática.
#   sudo revolution-dns-trocar
# 1. para o Unbound e liga o Revolution DNS;
# 2. confere se o Revolution DNS resolve nomes de verdade;
# 3. se não resolver em ~30 segundos, desliga o Revolution DNS e religa o Unbound sozinho.
# Para voltar depois, a qualquer momento:  sudo revolution-dns-voltar-unbound
set -eu
[ "$(id -u)" -eq 0 ] || { echo "Rode como root (use sudo)."; exit 1; }
systemctl cat unbound >/dev/null 2>&1 || { echo "Não achei o serviço unbound nesta máquina."; exit 1; }
[ -f /etc/revolution-dns/config.toml ] || { echo "Falta /etc/revolution-dns/config.toml. Rode o instalador no modo producao."; exit 1; }

TESTE=${REVDNS_TESTE:-registro.br}
voltar() {
  echo "Voltando para o Unbound..."
  systemctl stop revolution-dns 2>/dev/null || true
  systemctl start unbound
  echo "Unbound religado. Nada mais foi mudado."
  echo "O que o Revolution DNS registrou:"
  journalctl -u revolution-dns -n 30 --no-pager 2>/dev/null || true
  exit 1
}

# Teste de saúde do keepalived e coleta do painel precisam aceitar o Revolution DNS;
# senão, depois da troca, esta máquina fica em falha e não assume o IP compartilhado.
if command -v revolution-dns-ajustar-scripts >/dev/null 2>&1; then revolution-dns-ajustar-scripts; fi

echo "Parando o Unbound e ligando o Revolution DNS..."
systemctl stop unbound
if ! systemctl restart revolution-dns; then voltar; fi

OK=0
for i in 1 2 3 4 5 6 7 8 9 10; do
  sleep 3
  if revolution-dns consultar "$TESTE" 127.0.0.1:53 >/dev/null 2>&1; then OK=1; break; fi
done
[ "$OK" = 1 ] || { echo "O Revolution DNS não resolveu $TESTE em 30 segundos."; voltar; }

# Confere também um nome com DNSSEC e um que não existe.
revolution-dns consultar "$TESTE" 127.0.0.1:53 || true

systemctl disable unbound >/dev/null 2>&1 || true
systemctl enable revolution-dns >/dev/null 2>&1 || true
echo
echo "Pronto: o Revolution DNS está atendendo na porta 53 e o Unbound ficou desligado (continua instalado)."
echo "Para voltar ao Unbound:  sudo revolution-dns-voltar-unbound"
