# wbalab plays a Web Bot Auth bot: it serves a key directory over HTTPS, under a
# throwaway CA, and signs requests.

# Exports WBALAB, LAB, DIR_URL and SSL_CERT_DIR for the whole file.
wbalab_start() {
    WBALAB="$BATS_FILE_TMPDIR/wbalab"
    export WBALAB
    (cd "$BATS_TEST_DIRNAME/../.." && CGO_ENABLED=0 go build -o "$WBALAB" ./test/wbalab)

    LAB="$BATS_FILE_TMPDIR/lab"
    export LAB
    "$WBALAB" init -dir "$LAB"

    CFDIR="$BATS_TEST_DIRNAME/testdata/cfssl"
    mkdir -p "$LAB/ca"
    cfssl gencert -loglevel 2 --initca "$CFDIR/ca_root.json" | cfssljson --bare "$LAB/ca/root"
    cfssl gencert -loglevel 2 \
        -ca "$LAB/ca/root.pem" -ca-key "$LAB/ca/root-key.pem" \
        -config "$CFDIR/profiles.json" -profile=server "$CFDIR/server.json" \
        | cfssljson --bare "$LAB/server"

    "$WBALAB" serve -dir "$LAB" -addr-file "$LAB/addr" >"$LAB/serve.log" 2>&1 &
    echo $! >"$LAB/serve.pid"

    for _ in $(seq 50); do
        [[ -s "$LAB/addr" ]] && break
        sleep 0.1
    done

    DIR_URL="https://$(cat "$LAB/addr")/.well-known/http-message-signatures-directory"
    export DIR_URL

    # Trusts the test CA for this process tree only: crowdsec and cscli fetch the directory.
    SSL_CERT_DIR="/etc/ssl/certs:$LAB/ca"
    export SSL_CERT_DIR
}

wbalab_stop() {
    kill "$(cat "${LAB:-}/serve.pid" 2>/dev/null)" 2>/dev/null || true
}
