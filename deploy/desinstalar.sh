#!/bin/sh
# Remove o Revolution DNS. Mantém /etc/revolution-dns (apague à mão se quiser).
set -eu
RESOLV_CONF=${REVDNS_RESOLV_CONF:-/etc/resolv.conf}
RESOLVED_D=${REVDNS_RESOLVED_D:-/etc/systemd/resolved.conf.d}
RUN_RESOLV=${REVDNS_RUN_RESOLV:-/run/systemd/resolve/resolv.conf}
[ "$(id -u)" -eq 0 ] || { echo "Rode como root."; exit 1; }
systemctl disable --now revolution-dns 2>/dev/null || true
rm -f /etc/systemd/system/revolution-dns.service /usr/local/bin/revolution-dns /usr/local/bin/revolution-dns-comparar /usr/local/bin/revolution-dns-desinstalar \
      /usr/local/bin/revolution-dns-trocar /usr/local/bin/revolution-dns-voltar-unbound \
      /usr/local/bin/revolution-dns-ajustar-scripts
rm -rf /etc/systemd/system/revolution-dns.service.d
# Tira o atalho do unbound-control só se for o nosso.
if grep -q 'Revolution DNS' /usr/local/sbin/unbound-control 2>/dev/null; then rm -f /usr/local/sbin/unbound-control; fi
systemctl daemon-reload

# Devolve a porta 53 ao systemd-resolved, se o instalador tinha liberado.
if [ -f "$RESOLVED_D/revolution-dns.conf" ]; then
  rm -f "$RESOLVED_D/revolution-dns.conf"
  if [ -f /etc/revolution-dns/resolv.conf.link-original ]; then
    ln -sf "$(cat /etc/revolution-dns/resolv.conf.link-original)" "$RESOLV_CONF"
    rm -f /etc/revolution-dns/resolv.conf.link-original
  elif [ -f /etc/revolution-dns/resolv.conf.original ]; then
    rm -f "$RESOLV_CONF" && cp -p /etc/revolution-dns/resolv.conf.original "$RESOLV_CONF"
    rm -f /etc/revolution-dns/resolv.conf.original
  fi
  systemctl restart systemd-resolved 2>/dev/null || true
  echo "systemd-resolved voltou a usar a porta 53."
fi
# Se o Revolution DNS estava no lugar do Unbound, religa o Unbound.
if systemctl cat unbound >/dev/null 2>&1 && ! systemctl is-active --quiet unbound; then
  systemctl enable unbound >/dev/null 2>&1 || true
  systemctl start unbound && echo "Unbound religado."
fi
echo "Removido. A configuração ficou em /etc/revolution-dns."
