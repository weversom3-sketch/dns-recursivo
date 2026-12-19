#!/bin/sh
# Compara as respostas do Unbound com as do DNS novo, domínio por domínio.
# Uso: sh comparar.sh dominios-teste.txt [ip_unbound] [porta_unbound] [ip_novo] [porta_novo]
# Padrão: Unbound em 127.0.0.1:53 e o novo em 127.0.0.1:5300.
set -u
LISTA=${1:-dominios-teste.txt}
UIP=${2:-127.0.0.1}; UPORTA=${3:-53}
NIP=${4:-127.0.0.1}; NPORTA=${5:-5300}
command -v dig >/dev/null || { echo "Instale o dig (pacote dnsutils ou bind9-dnsutils)."; exit 1; }

status() { dig @"$1" -p "$2" "$3" "$4" +tries=1 +time=5 | sed -n 's/.*status: \([A-Z]*\).*/\1/p'; }
resp()   { dig @"$1" -p "$2" "$3" "$4" +short +tries=1 +time=5 | sort | tr '\n' ' '; }

iguais=0; cdn=0; erros=0
printf '%-32s %-5s %-10s %-10s %s\n' DOMINIO TIPO UNBOUND NOVO RESULTADO
while read -r dom; do
  case "$dom" in ''|\#*) continue ;; esac
  for tipo in A AAAA; do
    su=$(status "$UIP" "$UPORTA" "$dom" "$tipo"); sn=$(status "$NIP" "$NPORTA" "$dom" "$tipo")
    if [ -z "$su" ] || [ -z "$sn" ]; then
      r="SEM RESPOSTA"; erros=$((erros+1))
    elif [ "$su" != "$sn" ]; then
      r="DIFERENTE (status)"; erros=$((erros+1))
    elif [ "$(resp "$UIP" "$UPORTA" "$dom" "$tipo")" = "$(resp "$NIP" "$NPORTA" "$dom" "$tipo")" ]; then
      r="igual"; iguais=$((iguais+1))
    else
      r="IPs diferentes (normal em CDN)"; cdn=$((cdn+1))
    fi
    printf '%-32s %-5s %-10s %-10s %s\n' "$dom" "$tipo" "${su:-sem-resp}" "${sn:-sem-resp}" "$r"
  done
done < "$LISTA"
echo
echo "Iguais: $iguais | IPs diferentes (CDN): $cdn | Status diferente ou sem resposta: $erros"
[ "$erros" -eq 0 ] && echo "Nenhuma diferença de status." || echo "Veja as linhas com DIFERENTE ou SEM RESPOSTA."
