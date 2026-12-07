#!/bin/sh
# Runs every test_*.sh script of tests/e2e and tests/redteam. Called by `make e2e`.
set -u
dir=$(dirname "$0")

if [ ! -f /etc/glassbox-dev-vm ]; then
    echo "e2e: refusing to run: /etc/glassbox-dev-vm not found (dev VM only)" >&2
    exit 1
fi

E2E_COUNTS=$(mktemp)
export E2E_COUNTS

# Host security settings, compared before and after the whole run (SEC-5).
# Values that change by themselves are left out.
host_settings() {
    sysctl -a 2>/dev/null |
        grep -E '^(kernel\.|user\.|vm\.unprivileged|vm\.mmap_min_addr|fs\.protected|fs\.suid)' |
        grep -vE '^kernel\.(random|ns_last_pid|pty\.nr|sched_domain|perf_event_max_sample_rate)' |
        sort
    for f in /etc/security/limits.conf /etc/security/limits.d/* /etc/systemd/coredump.conf \
        /etc/sysctl.conf /etc/sysctl.d/* /etc/passwd /etc/group /etc/subuid /etc/subgid; do
        [ -f "$f" ] && sha256sum "$f"
    done
    nft list ruleset 2>&1 | sed 's/counter packets [0-9]* bytes [0-9]*//'
    cat /sys/fs/cgroup/cgroup.subtree_control
}
before=$(mktemp)
after=$(mktemp)
host_settings >"$before"

total=0
failed=0
for t in "$dir"/test_*.sh "$dir"/../redteam/test_*.sh; do
    [ -e "$t" ] || continue
    total=$((total + 1))
    echo "== $t"
    bash "$t" || {
        failed=$((failed + 1))
        echo "== FAILED: $t"
    }
done


host_settings >"$after"
echo "== host security settings unchanged (SEC-5)"
if [ -s "$before" ] && diff "$before" "$after"; then
    echo "  PASS $(wc -l <"$before") lines identical"
    echo "1 0" >>"$E2E_COUNTS"
else
    echo "  FAIL host settings changed or could not be read"
    echo "0 1" >>"$E2E_COUNTS"
    failed=$((failed + 1))
fi

awk '{ p += $1; f += $2 } END { printf "e2e: %d checks passed, %d failed\n", p, f }' "$E2E_COUNTS"
rm -f "$E2E_COUNTS" "$before" "$after"
rmdir /srv/glassbox-e2e 2>/dev/null
echo "e2e: $((total - failed > 0 ? total - failed : 0))/$total scripts passed"
[ "$failed" -eq 0 ] && [ "$total" -gt 0 ] && [ -z "${check_failed:-}" ]
