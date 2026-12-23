#!/usr/bin/env sh
# lab_cert.sh DIR: a throwaway CA (ca.crt) and a server certificate for *.lab.test (lab.crt, lab.key).
set -e
cd "$1"
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 -subj "/CN=Lab CA" \
    -keyout ca.key -out ca.crt 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=lab.test" \
    -keyout lab.key -out lab.csr 2>/dev/null
printf 'subjectAltName=DNS:*.lab.test\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n' > ext.cnf
openssl x509 -req -in lab.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 1 -extfile ext.cnf \
    -out lab.crt 2>/dev/null
