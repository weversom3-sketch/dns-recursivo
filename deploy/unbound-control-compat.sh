#!/bin/sh
# Atalho para sistemas que leem estatísticas com `unbound-control stats` ou
# `stats_noreset`: enquanto o Revolution DNS estiver no lugar do Unbound,
# responde no mesmo formato. Outros comandos vão para o unbound-control de verdade.
case "${1:-}" in
  stats|stats_noreset)
    if systemctl is-active --quiet revolution-dns 2>/dev/null; then
      exec /usr/local/bin/revolution-dns stats 127.0.0.1:9153
    fi ;;
esac
exec /usr/sbin/unbound-control "$@"
