#!/bin/sh
set -eu
store_dir=$(mktemp -d)
store=$store_dir/trust.p12
trap 'rm -f -- "$store"; rmdir -- "$store_dir"' EXIT
keytool -importcert -noprompt -alias glitchdeck -file "$GLITCHDECK_CA_CERT" \
    -storetype PKCS12 -keystore "$store" -storepass changeit
java -Djavax.net.ssl.trustStore="$store" -Djavax.net.ssl.trustStorePassword=changeit HttpSmoke.java
