#!/bin/sh
# Gera em dist/ um pacote por processador, com o programa estático e os scripts:
#   linux-x86_64 (servidor/PC), linux-arm64 (TV box 64 bits), linux-armv7 (TV box 32 bits).
# Precisa: alvos Rust *-musl, musl-gcc, gcc-aarch64-linux-gnu e gcc-arm-linux-gnueabihf.
set -eu
cd "$(dirname "$0")/.."
V=$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)
T=${CARGO_TARGET_DIR:-target}
NOFORT="-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=0"
export CC_aarch64_unknown_linux_musl=aarch64-linux-gnu-gcc CARGO_TARGET_AARCH64_UNKNOWN_LINUX_MUSL_LINKER=aarch64-linux-gnu-gcc
export CFLAGS_aarch64_unknown_linux_musl="$NOFORT"
export CC_armv7_unknown_linux_musleabihf=arm-linux-gnueabihf-gcc CARGO_TARGET_ARMV7_UNKNOWN_LINUX_MUSLEABIHF_LINKER=arm-linux-gnueabihf-gcc
export CFLAGS_armv7_unknown_linux_musleabihf="$NOFORT"
mkdir -p dist
for par in x86_64-unknown-linux-musl:linux-x86_64:strip \
           aarch64-unknown-linux-musl:linux-arm64:aarch64-linux-gnu-strip \
           armv7-unknown-linux-musleabihf:linux-armv7:arm-linux-gnueabihf-strip; do
  alvo=${par%%:*}; resto=${par#*:}; nome=${resto%%:*}; strip=${resto#*:}
  cargo build --release --target "$alvo" --bin revolution-dns
  D=$(mktemp -d)/revolution-dns-$V
  mkdir -p "$D"
  cp "$T/$alvo/release/revolution-dns" "$D/"
  $strip "$D/revolution-dns" 2>/dev/null || true
  cp deploy/revolution-dns.service deploy/config.lado-a-lado.toml deploy/config.tvbox.toml \
     deploy/config.android.toml deploy/instalar.sh deploy/desinstalar.sh deploy/comparar.sh \
     deploy/dominios-teste.txt deploy/LEIA-ME.md \
     deploy/trocar.sh deploy/voltar-unbound.sh deploy/ajustar-scripts.sh deploy/unbound-control-compat.sh "$D/"
  P="revolution-dns-$V-$nome.tar.gz"
  tar czf "dist/$P" -C "$(dirname "$D")" "revolution-dns-$V"
  (cd dist && sha256sum "$P" > "$P.sha256")
  echo "Pacote: dist/$P"
done
