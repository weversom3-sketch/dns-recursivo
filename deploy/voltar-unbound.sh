#!/bin/sh
# Volta para o Unbound: desliga o Revolution DNS e religa o Unbound como estava.
#   sudo revolution-dns-voltar-unbound
set -eu
[ "$(id -u)" -eq 0 ] || { echo "Rode como root (use sudo)."; exit 1; }
systemctl disable --now revolution-dns >/dev/null 2>&1 || true
systemctl enable unbound >/dev/null 2>&1 || true
systemctl start unbound
sleep 2
if systemctl is-active --quiet unbound; then
  echo "Unbound de volta na porta 53. O Revolution DNS continua instalado, desligado."
  echo "Para trocar de novo:  sudo revolution-dns-trocar"
else
  echo "O Unbound não subiu. Veja: journalctl -u unbound -n 30"
  exit 1
fi
