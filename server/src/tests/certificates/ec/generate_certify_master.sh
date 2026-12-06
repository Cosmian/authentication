#!/bin/bash
set -e

# Master key of POST /certify (test and dev fixture), separate from the TLS and JWT keys: a
# PKCS#8 P-384 private key from which each realm's CA key is derived.
cd "$(dirname "$0")"
rm -f certify-master.key.pem
openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:secp384r1 -out certify-master.key.pem
echo "Generated certify-master.key.pem (PKCS#8)"
