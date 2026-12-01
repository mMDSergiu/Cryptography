#!/usr/bin/env bash
# Runs the whole PKI scenario from start to end (used for the report and the presentation).
# It deletes the old ./pki folder first, so every run starts from zero.

cd "$(dirname "$0")"
rm -rf pki document.txt document.txt.*.sig

step() { echo; echo "==================== $1 ===================="; }

step "1. Create the Certification Authority (CA)"
./pki.sh init
./pki.sh info ca

step "2. Issue keys and certificates for two users: alice and bob"
./pki.sh issue alice
./pki.sh issue bob
./pki.sh info alice
./pki.sh list

step "3. Alice signs a document"
echo "Laboratory work no. 5 - PKI. This document is signed by Alice." > document.txt
cat document.txt
./pki.sh sign alice document.txt

step "4. Anyone (e.g. Bob) verifies Alice's signature"
./pki.sh verify alice document.txt

step "5. The document is modified -> the signature is no longer valid"
echo "Alice owes Bob 1000 lei." >> document.txt
./pki.sh verify alice document.txt
echo "Laboratory work no. 5 - PKI. This document is signed by Alice." > document.txt   # restore

step "6. The signature does not belong to Bob"
cp document.txt.alice.sig document.txt.bob.sig
./pki.sh verify bob document.txt
rm document.txt.bob.sig

step "7. The CA revokes Alice's certificate"
./pki.sh revoke alice
./pki.sh list

step "8. After revocation: verification fails and Alice cannot sign anymore"
./pki.sh verify alice document.txt
./pki.sh sign alice document.txt

step "9. Bob is still valid and can sign"
./pki.sh sign bob document.txt
./pki.sh verify bob document.txt
