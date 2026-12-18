#!/usr/bin/env bats

set -u

setup_file() {
    load "../lib/setup_file.sh"
    ./instance-data load
    INDEX_PATH=$(config_get '.config_paths.index_path')
    export INDEX_PATH
    CONFIG_DIR=$(config_get '.config_paths.config_dir')
    export CONFIG_DIR
}

teardown_file() {
    load "../lib/teardown_file.sh"
}

setup() {
    load "../lib/setup.sh"
    load "../lib/bats-file/load.bash"
    ./instance-data load
}

teardown() {
    :
}

#----------

@test "cscli hub <unknown command>" {
    rune -1 cscli hub foobar
    assert_output --partial "Usage:"
    assert_stderr --partial 'unknown command "foobar" for "cscli hub"'
}

@test "cscli hub list" {
    hub_purge_all

    # no items
    rune -0 cscli hub list
    assert_output "No items to display"
    rune -0 cscli hub list -o json
    assert_json '{"appsec-configs":[],"appsec-rules":[],parsers:[],scenarios:[],collections:[],contexts:[],postoverflows:[]}'
    rune -0 cscli hub list -o raw
    assert_output 'name,status,version,description,type'

    # default view is collection-centric: an installed collection shows a content summary,
    # and its (clean) sub-items are not listed individually
    rune -0 cscli collections install crowdsecurity/sshd
    rune -0 cscli hub list
    assert_output --regexp "collections.*crowdsecurity/sshd.*parser\(s\)"
    refute_output --partial 'crowdsecurity/ssh-bf'

    # an item that belongs to no installed collection shows in the standalone group
    rune -0 cscli parsers install crowdsecurity/whitelists
    rune -0 cscli hub list
    assert_output --partial 'crowdsecurity/sshd'
    assert_output --partial 'crowdsecurity/whitelists'

    # -a is a flat list of every item type, including those not installed
    rune -0 cscli hub list -a
    assert_output --partial 'crowdsecurity/sshd'
    assert_output --partial 'crowdsecurity/whitelists'
    assert_output --partial 'crowdsecurity/ssh-bf'
    assert_output --partial 'crowdsecurity/iptables'

    # json/raw keep the full installed per-type structure for scripts
    rune -0 cscli hub list -o json
    rune -0 jq -e '(.collections | length == 1) and (.parsers | length >= 1)' <(output)
    rune -0 cscli hub list -o raw
    assert_output --partial 'crowdsecurity/sshd'
    assert_output --partial 'crowdsecurity/whitelists'
    refute_output --partial 'crowdsecurity/iptables'
}

@test "taint does not propagate to non-installed parent collections" {
    hub_purge_all
    # sshd-logs is a dependency of several collections we do NOT install (linux, freebsd, ...)
    rune -0 cscli parsers install crowdsecurity/sshd-logs
    rune -0 truncate -s0 "$CONFIG_DIR/parsers/s01-parse/sshd-logs.yaml"

    # the installed parser is tainted
    rune -0 cscli parsers inspect crowdsecurity/sshd-logs -o json --no-metrics
    rune -0 jq -e '.tainted == true' <(output)

    # a collection that merely lists it, but is not installed, must not be marked tainted
    rune -0 cscli collections inspect crowdsecurity/linux -o json --no-metrics
    rune -0 jq -e '(.installed == false) and (.tainted == false)' <(output)
}

@test "cscli hub list (sub-collections are nested under their parent)" {
    hub_purge_all
    rune -0 cscli collections install crowdsecurity/nginx

    rune -0 cscli hub list
    # nginx is a root collection; base-http-scenarios is one of its dependencies
    assert_output --regexp "collections.*crowdsecurity/nginx"
    # the sub-collection is shown indented beneath it, not as its own root row
    assert_output --regexp "[├└]─.*crowdsecurity/base-http-scenarios"
}

@test "cscli hub list --full expands every installed leaf into the tree" {
    hub_purge_all
    rune -0 cscli collections install crowdsecurity/sshd

    # default view summarizes clean leaves: ssh-bf is not shown as its own row
    rune -0 cscli hub list
    refute_output --partial 'crowdsecurity/ssh-bf'

    # --full shows every installed leaf, indented under its collection
    rune -0 cscli hub list --full
    assert_output --regexp "[├└]─.*crowdsecurity/ssh-bf"

    # --full and -a are mutually exclusive
    rune -1 cscli hub list -a --full
    assert_stderr --partial 'none of the others can be'
}

@test "cscli hub list (tainted collection shows tainted sub-items as a tree)" {
    hub_purge_all
    rune -0 cscli collections install crowdsecurity/sshd

    # taint one scenario that belongs to the collection
    rune -0 truncate -s0 "$CONFIG_DIR/scenarios/ssh-bf.yaml"

    rune -0 cscli hub list --status tainted
    # the collection is reported tainted...
    assert_output --regexp "collections.*crowdsecurity/sshd.*tainted"
    # ...with the tainted sub-item indented beneath it
    assert_output --regexp "crowdsecurity/ssh-bf.*edited locally"
    # a clean sibling is not listed as its own row
    refute_output --partial 'crowdsecurity/ssh-slow-bf'
}

@test "cscli hub list --status" {
    hub_purge_all
    rune -0 cscli parsers install crowdsecurity/whitelists

    rune -0 cscli hub list --status up-to-date
    assert_output --partial 'crowdsecurity/whitelists'

    # a freshly installed item is not outdated
    rune -0 cscli hub list --status outdated
    assert_output 'No items to display'

    # not-installed candidates only show up with -a
    rune -0 cscli hub list -a --status not-installed
    assert_output --partial 'crowdsecurity/iptables'
    refute_output --partial 'crowdsecurity/whitelists'

    rune -1 cscli hub list --status bogus
    assert_stderr --partial 'invalid status "bogus"'
}

@test "cscli hub search" {
    hub_purge_all

    # at least one search term is required
    rune -1 cscli hub search
    assert_stderr --partial 'requires at least 1 arg'

    # search the local index by name, no install required
    rune -0 cscli hub search sshd
    assert_output --partial 'crowdsecurity/sshd'

    # multiple terms are ANDed together
    rune -0 cscli hub search http cve
    assert_output --partial 'http-cve'

    # no match: friendly message, exit 0
    rune -0 cscli hub search zzzznotanitem
    assert_output 'No matching items'

    # json output keeps the per-type structure
    rune -0 cscli hub search sshd -o json
    rune -0 jq -e '[.[][].name] | any(. == "crowdsecurity/sshd")' <(output)

    # status filter applies to search results
    rune -0 cscli collections install crowdsecurity/sshd
    rune -0 cscli hub search sshd --status installed
    assert_output --partial 'crowdsecurity/sshd'
    rune -0 cscli hub search sshd --status tainted
    assert_output 'No matching items'
}

@test "cscli hub list (invalid index)" {
    new_hub=$(jq <"$INDEX_PATH" '."appsec-rules"."crowdsecurity/vpatch-laravel-debug-mode".version="999"')
    echo "$new_hub" >"$INDEX_PATH"
    rune -0 cscli hub list --error
    assert_stderr --partial "invalid hub item appsec-rules:crowdsecurity/vpatch-laravel-debug-mode: latest version missing from index"

    rune -1 cscli appsec-rules install crowdsecurity/vpatch-laravel-debug-mode --force
    assert_stderr --partial "appsec-rules:crowdsecurity/vpatch-laravel-debug-mode: latest hash missing from index. The index file is invalid, please run 'cscli hub update' and try again"
}

@test "missing reference in hub index" {
    new_hub=$(jq <"$INDEX_PATH" 'del(.parsers."crowdsecurity/smb-logs") | del (.scenarios."crowdsecurity/mysql-bf")')
    echo "$new_hub" >"$INDEX_PATH"
    rune -0 cscli hub list --error
    assert_stderr --partial "can't find parsers:crowdsecurity/smb-logs, required by crowdsecurity/smb"
    assert_stderr --partial "can't find scenarios:crowdsecurity/mysql-bf, required by crowdsecurity/mysql"
}

@test "loading hub reports tainted items (subitem is tainted)" {
    rune -0 cscli collections install crowdsecurity/sshd
    rune -0 cscli hub list
    refute_stderr --partial "tainted"
    rune -0 truncate -s0 "$CONFIG_DIR/parsers/s01-parse/sshd-logs.yaml"
    rune -0 cscli hub list
    assert_stderr --partial "crowdsecurity/sshd is tainted by parsers:crowdsecurity/sshd-logs"
}

@test "loading hub reports tainted items (subitem is not installed)" {
    rune -0 cscli collections install crowdsecurity/sshd
    rune -0 cscli hub list
    refute_stderr --partial "tainted"
    rune -0 rm "$CONFIG_DIR/parsers/s01-parse/sshd-logs.yaml"
    rune -0 cscli hub list
    assert_stderr --partial "crowdsecurity/sshd is tainted by missing parsers:crowdsecurity/sshd-logs"
}

@test "an install symlink can have a different name than the items it points to" {
    rune -0 cscli scenarios install crowdsecurity/ssh-bf
    rune -0 cscli scenarios inspect crowdsecurity/ssh-bf -o json
    rune -0 jq -r '.local_path' <(output)
    rune -0 mv "$output" "$CONFIG_DIR/scenarios/newname.yaml"
    rune -0 cscli hub list -o json
    rune -0 jq -r '.scenarios.[].name' <(output)
    assert_output 'crowdsecurity/ssh-bf'

    rune -0 cscli scenarios inspect crowdsecurity/ssh-bf -o json
    rune -0 jq -r '.installed' <(output)
    assert_output true

    rune -0 cscli scenarios remove crowdsecurity/ssh-bf
    assert_output - <<-EOT
	Action plan:
	❌ disable
	 scenarios: crowdsecurity/ssh-bf

	disabling scenarios:crowdsecurity/ssh-bf

	$RELOAD_MESSAGE
	EOT
    refute_stderr

    rune -0 cscli scenarios inspect crowdsecurity/ssh-bf -o json
    rune -0 jq -r '.installed' <(output)
    assert_output false
}

@test "cscli hub update" {
    rm -f "$INDEX_PATH"
    rune -0 cscli hub update
    assert_output "Downloading $INDEX_PATH"
    rune -0 cscli hub update
    assert_output "Nothing to do, the hub index is up to date."
    # no warning when the hub has no data index
    refute_stderr

    # hub update must honor the --error flag to be silent in noop cron jobs
    rune -0 cscli hub update --error
    refute_output
    refute_stderr
}

@test "cscli hub upgrade (up to date)" {
    rune -0 cscli hub upgrade
    assert_output - <<-EOT
	Action plan:
	🔄 check & update data files
	EOT

    rune -0 cscli parsers install crowdsecurity/syslog-logs
    rune -0 cscli hub upgrade --force
    assert_output - <<-EOT
	Action plan:
	🔄 check & update data files
	EOT

    # hub upgrade must honor the --error flag to be silent in noop cron jobs
    rune -0 cscli hub upgrade --error
    refute_output
    refute_stderr

    skip "todo: data files are re-downloaded with --force"
}

@test "cscli hub upgrade (with local items)" {
    mkdir -p "$CONFIG_DIR/collections"
    touch "$CONFIG_DIR/collections/foo.yaml"
    rune -0 cscli hub upgrade
    assert_stderr --partial 'collections:foo.yaml - not downloading local item'

    assert_output - <<-EOT
	Action plan:
	🔄 check & update data files
	EOT
}

@test "cscli hub types" {
    rune -0 cscli hub types -o raw
    assert_line "parsers"
    assert_line "postoverflows"
    assert_line "scenarios"
    assert_line "contexts"
    assert_line "collections"
    rune -0 cscli hub types -o human
    rune -0 yq -o json <(output)
    assert_json '["parsers","postoverflows","scenarios","contexts","appsec-configs","appsec-rules","collections"]'
    rune -0 cscli hub types -o json
    assert_json '["parsers","postoverflows","scenarios","contexts","appsec-configs","appsec-rules","collections"]'
}

@test "cscli waf aliases for hub items" {
    rune -0 cscli waf-configs list -o json
    rune -0 jq -e '."appsec-configs"' <(output)

    rune -0 cscli waf-rules list -o json
    rune -0 jq -e '."appsec-rules"' <(output)
}
