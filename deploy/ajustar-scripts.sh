#!/bin/sh
# Revolution DNS: ajusta os scripts da máquina que conferem o serviço "unbound".
#   sudo revolution-dns-ajustar-scripts
# Rodado pelo instalador (modo producao) e pelo revolution-dns-trocar, antes de cada troca.
# Teste de saúde do keepalived, coleta do painel etc. costumam fazer
# "systemctl is-active -q unbound". Para eles aceitarem também o Revolution DNS,
# sem ninguém mexer à mão, troca só as formas seguras
#   systemctl is-active -q unbound || ...      e      if systemctl is-active -q unbound; then
# por "unbound || revolution-dns". Guarda uma cópia (.antes-revolution-dns) e
# não mexe em linha que já cita o revolution-dns. Com o Unbound de volta, continuam valendo.
set -u
[ "$(id -u)" -eq 0 ] || { echo "Rode como root (use sudo)."; exit 1; }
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
