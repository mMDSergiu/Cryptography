#!/usr/bin/env bash
# Lab 5 - Public Key Infrastructure (PKI) with OpenSSL
#
# Usage:
#   ./pki.sh init                  create the CA: RSA 4096 key + self-signed certificate (3650 days)
#   ./pki.sh issue  <user>         create the user's RSA 2048 key + certificate signed by the CA (365 days)
#   ./pki.sh sign   <user> <file>  sign a file with the user's private key  -> <file>.<user>.sig
#   ./pki.sh verify <user> <file>  check the user's certificate (CA + revocation list) and the signature
#   ./pki.sh revoke <user>         revoke the user's certificate and publish a new CRL
#   ./pki.sh list                  list all issued certificates (V = valid, R = revoked)
#   ./pki.sh info   <user|ca>      show key size, validity dates and issuer of a certificate

set -e
export MSYS_NO_PATHCONV=1          # Git Bash on Windows: do not turn "/CN=..." into a file path

# convert a path to a form the openssl program understands (C:/... on Windows)
native_path() {
    local p
    p="$(cd "$(dirname "$1")" && pwd)/$(basename "$1")"
    if command -v cygpath >/dev/null 2>&1; then cygpath -m "$p"; else echo "$p"; fi
}

# resolve the file argument before changing directory
FILE_ARG=""
if [ -n "$3" ]; then
    [ -f "$3" ] || { echo "Error: file '$3' not found."; exit 1; }
    FILE_ARG="$(native_path "$3")"
fi

cd "$(dirname "$0")"               # all PKI files live in ./pki next to this script
CA=pki/ca
USERS=pki/users
CNF=$CA/openssl.cnf

need_ca()   { [ -f $CA/ca.crt ] || { echo "Error: the CA does not exist. Run: ./pki.sh init"; exit 1; }; }
need_user() {
    [ -n "$1" ] || { echo "Error: give a user name."; exit 1; }
    [ -f $USERS/$1/$1.crt ] || { echo "Error: user '$1' has no certificate. Run: ./pki.sh issue $1"; exit 1; }
}

# returns 0 if the certificate is signed by our CA, not expired and not revoked
cert_ok() {
    openssl verify -CAfile $CA/ca.crt -crl_check -CRLfile $CA/crl.pem $USERS/$1/$1.crt
}

case "$1" in
init)
    if [ -f $CA/ca.crt ]; then echo "The CA already exists in $CA."; exit 0; fi
    mkdir -p $CA/newcerts $USERS
    : > $CA/index.txt
    echo 1000 > $CA/serial
    echo 1000 > $CA/crlnumber
    cat > $CNF <<'EOF'
[ ca ]
default_ca = CA_default

[ CA_default ]
dir              = pki/ca
database         = $dir/index.txt
new_certs_dir    = $dir/newcerts
certificate      = $dir/ca.crt
private_key      = $dir/ca.key
serial           = $dir/serial
crlnumber        = $dir/crlnumber
default_md       = sha256
default_days     = 365
default_crl_days = 30
policy           = policy_any
unique_subject   = no

[ policy_any ]
countryName      = optional
organizationName = optional
commonName       = supplied

[ req ]
distinguished_name = req_dn
[ req_dn ]

[ v3_ca ]
basicConstraints       = critical, CA:TRUE
keyUsage               = critical, keyCertSign, cRLSign
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid:always, issuer

[ usr_cert ]
basicConstraints       = CA:FALSE
keyUsage               = critical, digitalSignature, nonRepudiation
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid, issuer
EOF
    echo "[1] Generating the CA private key (RSA, 4096 bits)..."
    openssl genrsa -out $CA/ca.key 4096 2>/dev/null
    echo "[2] Creating the self-signed CA certificate (valid 3650 days = 10 years)..."
    openssl req -config $CNF -new -x509 -key $CA/ca.key -sha256 -days 3650 \
        -extensions v3_ca -subj "/C=MD/O=UTM FAF-242/CN=FAF-242 Root CA" -out $CA/ca.crt
    echo "[3] Creating the (empty) certificate revocation list..."
    openssl ca -config $CNF -gencrl -out $CA/crl.pem 2>/dev/null
    echo "CA ready: $CA/ca.key, $CA/ca.crt, $CA/crl.pem"
    ;;

issue)
    need_ca
    [ -n "$2" ] || { echo "Usage: ./pki.sh issue <user>"; exit 1; }
    U=$2
    mkdir -p $USERS/$U
    echo "[1] Generating the private key of '$U' (RSA, 2048 bits)..."
    openssl genrsa -out $USERS/$U/$U.key 2048 2>/dev/null
    echo "[2] Creating the certificate signing request (CSR)..."
    openssl req -config $CNF -new -key $USERS/$U/$U.key -subj "/C=MD/O=UTM FAF-242/CN=$U" -out $USERS/$U/$U.csr
    echo "[3] The CA signs the request -> certificate valid 365 days..."
    openssl ca -config $CNF -batch -notext -extensions usr_cert -days 365 \
        -in $USERS/$U/$U.csr -out $USERS/$U/$U.crt 2>/dev/null
    echo "Issued: $USERS/$U/$U.key (private key) and $USERS/$U/$U.crt (certificate)"
    openssl x509 -in $USERS/$U/$U.crt -noout -serial -subject -dates
    ;;

sign)
    need_ca; need_user "$2"
    [ -n "$FILE_ARG" ] || { echo "Usage: ./pki.sh sign <user> <file>"; exit 1; }
    U=$2
    if ! cert_ok "$U" >/dev/null 2>&1; then
        echo "Refused: the certificate of '$U' is revoked or invalid, '$U' cannot sign anymore."
        exit 1
    fi
    openssl dgst -sha256 -sign $USERS/$U/$U.key -out "$FILE_ARG.$U.sig" "$FILE_ARG"
    echo "File signed by '$U' (RSA + SHA-256). Signature: $(basename "$FILE_ARG").$U.sig"
    ;;

verify)
    need_ca; need_user "$2"
    [ -n "$FILE_ARG" ] || { echo "Usage: ./pki.sh verify <user> <file>"; exit 1; }
    U=$2
    SIG="$FILE_ARG.$U.sig"
    [ -f "$SIG" ] || { echo "Error: signature file $(basename "$SIG") not found."; exit 1; }
    echo "[1] Checking the certificate of '$U' (issued by our CA? expired? revoked?):"
    if ! cert_ok "$U" 2>&1; then
        echo "RESULT: INVALID - the certificate of '$U' is not trusted (revoked or not issued by the CA)."
        exit 1
    fi
    echo "[2] Checking the signature with the public key from the certificate:"
    openssl x509 -in $USERS/$U/$U.crt -pubkey -noout > $USERS/$U/$U.pub
    if openssl dgst -sha256 -verify $USERS/$U/$U.pub -signature "$SIG" "$FILE_ARG"; then
        echo "RESULT: VALID - the file was signed by '$U' and was not modified."
    else
        echo "RESULT: INVALID - the file was modified or the signature does not belong to '$U'."
        exit 1
    fi
    ;;

revoke)
    need_ca; need_user "$2"
    U=$2
    echo "[1] Revoking the certificate of '$U'..."
    openssl ca -config $CNF -revoke $USERS/$U/$U.crt 2>&1 | grep -i -E "revok|already" || true
    echo "[2] Publishing the new certificate revocation list (CRL)..."
    openssl ca -config $CNF -gencrl -out $CA/crl.pem 2>/dev/null
    openssl crl -in $CA/crl.pem -noout -text | grep -E "Serial Number|Revocation Date"
    ;;

list)
    need_ca
    echo "Status  Expires(YYMMDD)  Serial  Subject"
    awk -F'\t' '{ printf "  %s     %s    %s    %s\n", $1, substr($2,1,6), $4, $6 }' $CA/index.txt
    ;;

info)
    need_ca
    if [ "$2" = "ca" ]; then C=$CA/ca.crt; else need_user "$2"; C=$USERS/$2/$2.crt; fi
    openssl x509 -in $C -noout -subject -issuer -dates
    openssl x509 -in $C -noout -text | grep -E "Public-Key|Signature Algorithm" | sed 's/^ *//' | sort -u
    ;;

*)
    sed -n '3,11p' "$0" | sed 's/^# \{0,1\}//'
    ;;
esac
