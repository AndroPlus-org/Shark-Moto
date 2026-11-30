#!/bin/bash
# Build Hybrid Mount KO in the DDK container using the built-in 6.18.32 KDIR.
# Run from WSL: bash /mnt/c/Users/hosig/Documents/git/Shark-Moto/lkm/wsl-build-hm.sh
set -e
REPO=/mnt/c/Users/hosig/Documents/git/Shark-Moto
IMG=ghcr.io/ylarod/ddk-min:android17-6.18-20260828
mkdir -p "$REPO/lkm/out"

echo "=== built-in KDIR version ==="
docker run --rm "$IMG" bash -lc '
  K=/opt/ddk/kdir/android17-6.18
  grep -E "^(VERSION|PATCHLEVEL|SUBLEVEL)" "$K/Makefile" 2>/dev/null | head -3
  ls "$K/Module.symvers" >/dev/null 2>&1 && echo "Module.symvers: present" || echo "Module.symvers: MISSING"
'

echo "=== build hybridmount against built-in KDIR (6.18.32) ==="
docker run --rm \
  -v "$REPO/lkm/hybridmount":/src/hybridmount:ro \
  -v "$REPO/lkm/out":/out \
  "$IMG" bash -lc '
    set -e
    K=/opt/ddk/kdir/android17-6.18
    rm -rf /tmp/hm && cp -r /src/hybridmount /tmp/hm
    cd /tmp/hm
    make -k -C "$K" M=/tmp/hm ARCH=arm64 CC=clang LLVM=1 LLVM_IAS=1 modules -j"$(nproc)" 2>&1 | tail -30
    echo "--- result ---"
    if [ -f /tmp/hm/hybridmount.ko ]; then
      cp /tmp/hm/hybridmount.ko /out/hybridmount-builtin-6.18.32.ko
      ls -l /out/hybridmount-builtin-6.18.32.ko
      echo -n "vermagic: "; strings -a /out/hybridmount-builtin-6.18.32.ko | grep -m1 "vermagic="
      echo BUILD_DONE
    else
      echo "BUILD_FAILED: no hybridmount.ko"
      ls -la /tmp/hm/*.o /tmp/hm/*.ko 2>&1 | head
    fi
  '
