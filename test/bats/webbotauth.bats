#!/usr/bin/env bats

set -u

# Web Bot Auth: cscli registers a bot key directory and LAPI stores it.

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
}

teardown() {
    ./instance-crowdsec stop
}

#----------

@test "cscli bot auth: add, list, inspect, remove" {
    ./instance-crowdsec start

    rune -0 cscli bot auth add testbot "$DIR_URL" --label ai-agent -d "test bot" --require-signed-directory
    assert_output "bot auth entry 'testbot' added with 1 key(s)"

    rune -0 cscli bot auth list -o json
    rune -0 jq -c '.[] | [.name, .url, .labels, .require_signed_directory, (.keys | length), .keys[0].directory_signed, .keys[0].supported]' <(output)
    assert_output "[\"testbot\",\"$DIR_URL\",[\"ai-agent\"],true,1,true,true]"

    rune -0 cscli bot auth inspect testbot -o json
    rune -0 jq -r '.description' <(output)
    assert_output "test bot"

    rune -0 cscli bot auth refresh testbot
    assert_output "bot auth entry 'testbot' refreshed: 1 key(s)"

    rune -0 cscli bot auth remove testbot
    rune -0 cscli bot auth list -o json
    assert_json '[]'

    rune -1 cscli bot auth inspect testbot
}
