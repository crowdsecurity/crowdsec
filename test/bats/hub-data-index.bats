#!/usr/bin/env bats

# Data files listed in the hub data index (.data-index.json).
# A local http server plays both the hub and the data host: its access log tells which URLs cscli requested.

set -u

setup_file() {
    load "../lib/setup_file.sh"
}

teardown_file() {
    load "../lib/teardown_file.sh"
}

setup() {
    load "../lib/setup.sh"
    load "../lib/bats-file/load.bash"
    ./instance-data load

    INDEX_PATH=$(config_get '.config_paths.index_path')
    DATA_DIR=$(config_get '.config_paths.data_dir')
    DATA_INDEX="$(dirname "$INDEX_PATH")/.data-index.json"
    SRV_DIR="$BATS_TEST_TMPDIR/srv"
    SRV_LOG="$BATS_TEST_TMPDIR/srv.log"
    mkdir -p "$SRV_DIR/testbranch/web" "$SRV_DIR/web" "$SRV_DIR/master"

    # O_APPEND, so the log can be truncated between commands
    : >"$SRV_LOG"
    python3 -u -m http.server --bind 127.0.0.1 --directory "$SRV_DIR" 0 >>"$SRV_LOG" 2>&1 &
    SRV_PID=$!
    SRV_PORT=""
    for _ in $(seq 50); do
        SRV_PORT=$(sed -n 's/.* port \([0-9]*\) .*/\1/p' "$SRV_LOG")
        [[ -n "$SRV_PORT" ]] && break
        sleep 0.1
    done
    [[ -n "$SRV_PORT" ]] || fail "http server did not start: $(cat "$SRV_LOG")"
    SRV="http://127.0.0.1:$SRV_PORT"

    config_set ".cscli.__hub_url_template__=\"$SRV/%s/%s\" | .cscli.__hub_data_url__=\"$SRV\" | .cscli.__hub_data_branch__=\"testbranch\""

    # one scenario with one data file
    cat >"$BATS_TEST_TMPDIR/scen1.yaml" <<-EOT
	type: leaky
	name: author/scen1
	data:
	  - source_url: $SRV/web/test.txt
	    dest_file: test.txt
	    type: string
	EOT
    digest=$(sha256sum "$BATS_TEST_TMPDIR/scen1.yaml" | cut -d' ' -f1)
    jq -n --rawfile c "$BATS_TEST_TMPDIR/scen1.yaml" --arg d "$digest" \
        '{scenarios: {"author/scen1": {path: "scenarios/author/scen1.yaml", version: "0.1", versions: {"0.1": {digest: $d}}, content: $c}}}' \
        >"$INDEX_PATH"
    cp "$INDEX_PATH" "$SRV_DIR/master/.index.json"

    # v1 was published, v2 is the latest
    echo v2 >"$SRV_DIR/testbranch/web/test.txt"
    jq -n --arg v1 "$(sha v1)" --arg v2 "$(sha v2)" \
        '{format: 1, files: {"web/test.txt": {latest: $v2, versions: {($v1): {size: 3}, ($v2): {size: 3}}}}}' \
        >"$SRV_DIR/testbranch/.data-index.json"
}

teardown() {
    kill "$SRV_PID" 2>/dev/null || true
}

sha() {
    echo "$1" | sha256sum | cut -d' ' -f1
}

# requests received since the last call
requests() {
    sed -n 's/.*"\(GET\|HEAD\) \([^ ]*\) .*" \([0-9]*\) .*/\1 \2 \3/p' "$SRV_LOG"
    : >"$SRV_LOG"
}

#----------

@test "install: data file downloaded from the data branch" {
    rune -0 cscli scenarios install author/scen1
    assert_line "downloading $SRV/testbranch/web/test.txt"
    refute_stderr
    assert_file_contains "$DATA_DIR/test.txt" '^v2$'
    assert_file_exists "$DATA_INDEX"
    assert_file_exists "$DATA_INDEX.meta"

    rune -0 requests
    assert_output - <<-EOT
	GET /testbranch/.data-index.json 200
	GET /testbranch/web/test.txt 200
	EOT
}

@test "upgrade: an up-to-date data file is not requested" {
    rune -0 cscli scenarios install author/scen1
    rune -0 requests

    rune -0 cscli hub upgrade
    refute_output --partial "downloading"
    refute_stderr
    rune -0 requests
    refute_output
}

@test "upgrade: an older published version is replaced" {
    rune -0 cscli scenarios install author/scen1
    echo v1 >"$DATA_DIR/test.txt"

    rune -0 cscli hub upgrade
    assert_line "downloading $SRV/testbranch/web/test.txt"
    refute_stderr
    assert_file_contains "$DATA_DIR/test.txt" '^v2$'
}

@test "upgrade: an edited data file is kept, unless --force" {
    rune -0 cscli scenarios install author/scen1
    echo mine >"$DATA_DIR/test.txt"
    rune -0 requests

    rune -0 cscli hub upgrade
    assert_stderr --partial "test.txt does not match any published version of web/test.txt, not updating it (use --force to overwrite)"
    assert_file_contains "$DATA_DIR/test.txt" '^mine$'
    rune -0 requests
    refute_output

    rune -0 cscli hub upgrade --force
    assert_line "downloading $SRV/testbranch/web/test.txt"
    assert_file_contains "$DATA_DIR/test.txt" '^v2$'
}

@test "upgrade --dry-run: nothing requested or written" {
    rune -0 cscli scenarios install author/scen1
    echo v1 >"$DATA_DIR/test.txt"
    rune -0 requests

    rune -0 cscli hub upgrade --dry-run
    assert_file_contains "$DATA_DIR/test.txt" '^v1$'
    rune -0 requests
    refute_output
}

@test "install: no copy on the data branch, falls back to the root" {
    mv "$SRV_DIR/testbranch/web/test.txt" "$SRV_DIR/web/test.txt"

    rune -0 cscli scenarios install author/scen1
    assert_file_contains "$DATA_DIR/test.txt" '^v2$'
    rune -0 requests
    assert_output - <<-EOT
	GET /testbranch/.data-index.json 200
	GET /testbranch/web/test.txt 404
	GET /web/test.txt 200
	EOT
}

@test "install: a data file that doesn't match the index is not written" {
    echo tampered >"$SRV_DIR/testbranch/web/test.txt"

    rune -1 cscli scenarios install author/scen1
    assert_stderr --partial "hash mismatch: expected $(sha v2), got $(sha tampered)"
    assert_file_not_exists "$DATA_DIR/test.txt"
}

@test "hub update: no data index on the hub, no warning" {
    rm "$SRV_DIR/testbranch/.data-index.json"

    rune -0 cscli hub update
    refute_stderr
    assert_file_not_exists "$DATA_INDEX"

    # data files are then checked the old way
    echo v2 >"$SRV_DIR/web/test.txt"
    rune -0 cscli scenarios install author/scen1
    refute_stderr
    assert_file_contains "$DATA_DIR/test.txt" '^v2$'
    rune -0 requests
    assert_line --partial "/web/test.txt 200"
    refute_line --partial "/testbranch/web/test.txt"
}

@test "a local data index the hub no longer serves is dropped" {
    rune -0 cscli hub update
    assert_file_exists "$DATA_INDEX"
    rune -0 cscli scenarios install author/scen1

    # the hub drops the index (another branch, a downgrade...)
    rm "$SRV_DIR/testbranch/.data-index.json"
    echo v3 >"$SRV_DIR/web/test.txt"
    echo mine >"$DATA_DIR/test.txt"
    rune -0 cscli hub update
    refute_stderr
    assert_file_not_exists "$DATA_INDEX"
    assert_file_not_exists "$DATA_INDEX.meta"

    # old way: compared with the source_url. The stale index would fetch v2 from the branch.
    rune -0 cscli hub upgrade --force
    refute_stderr
    assert_file_contains "$DATA_DIR/test.txt" '^v3$'
}
