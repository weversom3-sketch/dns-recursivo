#!/bin/sh
# Remove o DNS recursivo. Mantém /etc/dns-recursivo (apague à mão se quiser).
set -eu
[ "$(id -u)" -eq 0 ] || { echo "Rode como root."; exit 1; }
systemctl disable --now dns-recursivo 2>/dev/null || true
rm -f /etc/systemd/system/dns-recursivo.service /usr/local/bin/dns-recursivo
systemctl daemon-reload
echo "Removido. A configuração ficou em /etc/dns-recursivo."
