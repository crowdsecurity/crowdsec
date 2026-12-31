#!/usr/bin/env bats

set -u

# Web Bot Auth: the WAF verifies requests signed with a registered bot key.

setup_file() {
    load "../lib/setup_file.sh"
    load "../lib/wbalab.bash"
    wbalab_start
}

teardown_file() {
    load "../lib/wbalab.bash"
    wbalab_stop
    load "../lib/teardown_file.sh"
}

setup() {
    load "../lib/setup.sh"
    ./instance-data load
    CONFIG_DIR=$(dirname "$CONFIG_YAML")
    ACQUIS_DIR=$(config_get '.crowdsec_service.acquisition_dir')
    mkdir -p "$ACQUIS_DIR" "$CONFIG_DIR/appsec-configs"
    SOCKET="$BATS_TEST_TMPDIR/sock"
    export SOCKET
}

teardown() {
    ./instance-crowdsec stop
}

#----------

# A hook drops requests verified as testbot, so the response shows what rules see.
write_appsec_config() {
    cat >"$CONFIG_DIR/appsec-configs/wba-test.yaml" <<-EOT
	name: custom/wba-test
	default_remediation: ban
	pre_eval:
	  - filter: web_bot_auth.Status == "valid" && "testbot" in web_bot_auth.Names
	    apply:
	      - DropRequest("verified testbot")
	EOT

    cat >"$ACQUIS_DIR/appsec.yaml" <<-EOT
	source: appsec
	listen_socket: $SOCKET
	labels:
	  type: appsec
	appsec_config: custom/wba-test
	EOT
}

# appsec_request <host> <uri> [wbalab sign args...]: send what a bouncer forwards.
# With GZ_BODY set, POST that file as a gzip-encoded body.
appsec_request() {
    local host=$1 uri=$2 verb=GET
    shift 2

    local -a extra=()
    if [[ -n "${GZ_BODY:-}" ]]; then
        verb=POST
        extra+=(--data-binary "@$GZ_BODY" -H "Content-Encoding: gzip")
    fi

    if [[ $# -gt 0 ]]; then
        while IFS= read -r line; do
            extra+=(-H "$line")
        done < <("$WBALAB" sign -dir "$LAB" -method "$verb" -authority "$host" -target "$uri" "$@")
    fi

    curl -sS --unix-socket "$SOCKET" \
        -H "x-crowdsec-appsec-api-key: appkey" \
        -H "x-crowdsec-appsec-ip: 1.2.3.4" \
        -H "x-crowdsec-appsec-uri: $uri" \
        -H "x-crowdsec-appsec-host: $host" \
        -H "x-crowdsec-appsec-verb: $verb" \
        "${extra[@]}" \
        'http://fakehost'
}

metric() {
    local addr port
    addr=$(config_get '.prometheus.listen_addr')
    port=$(config_get '.prometheus.listen_port')
    curl -sS "http://$addr:$port/metrics" | grep "^$1" || true
}

@test "signed requests through the WAF" {
    write_appsec_config
    rune -0 cscli bot auth add testbot "$DIR_URL" --label ai-agent
    rune -0 cscli bouncers add appsecbouncer --key appkey

    ./instance-crowdsec start

    # The WAF syncs its keys from LAPI shortly after start.
    for _ in $(seq 30); do
        out=$(appsec_request shop.example /cart -agent "$DIR_URL" 2>/dev/null || true)
        [[ "$out" == *'"ban"'* ]] && break
        sleep 1
    done

    rune -0 appsec_request shop.example /cart
    assert_json '{action:"allow",http_status:200}'

    rune -0 appsec_request shop.example /cart -agent "$DIR_URL"
    assert_json '{action:"ban",http_status:403}'

    # Replayed on another path: the signature no longer covers it.
    rune -0 appsec_request shop.example /admin -agent "$DIR_URL" -target /cart
    assert_json '{action:"allow",http_status:200}'

    rune -0 appsec_request shop.example /cart -agent "https://unknown.example/keys"
    assert_json '{action:"allow",http_status:200}'

    rune -0 appsec_request shop.example /cart -agent "$DIR_URL" -created-offset -48h
    assert_json '{action:"allow",http_status:200}'

    # The digest covers the body as sent, still compressed.
    printf 'a=1&b=2' | gzip -n >"$BATS_TEST_TMPDIR/body.gz"
    printf 'a=1&b=3' | gzip -n >"$BATS_TEST_TMPDIR/tampered.gz"

    GZ_BODY="$BATS_TEST_TMPDIR/body.gz" rune -0 appsec_request shop.example /cart -agent "$DIR_URL" -body-file "$BATS_TEST_TMPDIR/body.gz"
    assert_json '{action:"ban",http_status:403}'

    GZ_BODY="$BATS_TEST_TMPDIR/tampered.gz" rune -0 appsec_request shop.example /cart -agent "$DIR_URL" -body-file "$BATS_TEST_TMPDIR/body.gz"
    assert_json '{action:"allow",http_status:200}'

    rune -0 metric cs_appsec_web_bot_auth
    assert_line --regexp '^cs_appsec_web_bot_auth_bot_total\{appsec_engine="[^"]*",name="testbot"\} [0-9]+$'
    assert_line --regexp '^cs_appsec_web_bot_auth_total\{appsec_engine="[^"]*",reason="",status="valid"\} [0-9]+$'
    assert_output --partial 'reason="digest_mismatch",status="invalid"} 1'
    assert_output --partial 'reason="bad_signature",status="invalid"'
    assert_output --partial 'reason="unknown_key",status="unknown_key"'
    assert_output --partial 'reason="expired",status="invalid"'
}
