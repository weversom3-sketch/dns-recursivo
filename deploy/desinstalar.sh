#!/bin/sh
# Remove o DNS recursivo. Mantém /etc/dns-recursivo (apague à mão se quiser).
set -eu
RESOLV_CONF=${DNSREC_RESOLV_CONF:-/etc/resolv.conf}
RESOLVED_D=${DNSREC_RESOLVED_D:-/etc/systemd/resolved.conf.d}
RUN_RESOLV=${DNSREC_RUN_RESOLV:-/run/systemd/resolve/resolv.conf}
[ "$(id -u)" -eq 0 ] || { echo "Rode como root."; exit 1; }
systemctl disable --now dns-recursivo 2>/dev/null || true
rm -f /etc/systemd/system/dns-recursivo.service /usr/local/bin/dns-recursivo /usr/local/bin/dns-recursivo-comparar /usr/local/bin/dns-recursivo-desinstalar
systemctl daemon-reload

# Devolve a porta 53 ao systemd-resolved, se o instalador tinha liberado.
if [ -f "$RESOLVED_D/dns-recursivo.conf" ]; then
  rm -f "$RESOLVED_D/dns-recursivo.conf"
  if [ -f /etc/dns-recursivo/resolv.conf.link-original ]; then
    ln -sf "$(cat /etc/dns-recursivo/resolv.conf.link-original)" "$RESOLV_CONF"
    rm -f /etc/dns-recursivo/resolv.conf.link-original
  elif [ -f /etc/dns-recursivo/resolv.conf.original ]; then
    rm -f "$RESOLV_CONF" && cp -p /etc/dns-recursivo/resolv.conf.original "$RESOLV_CONF"
    rm -f /etc/dns-recursivo/resolv.conf.original
  fi
  systemctl restart systemd-resolved 2>/dev/null || true
  echo "systemd-resolved voltou a usar a porta 53."
fi
echo "Removido. A configuração ficou em /etc/dns-recursivo."
