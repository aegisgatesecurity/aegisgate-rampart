#!/bin/bash
# opsec-scan regression tests (2026-12-20) — the broken-pipe misclassification class.
#
# Background: run 50597570611 flaked because `echo "$CONTENT" | grep -q` under
# pipefail turns a successful match into exit 141 (SIGPIPE on echo), which a
# negated exemption check read as a FALSE FAIL. The scan was restructured to
# grep a content file (gq) with fail-loud semantics; these tests pin that:
#   T1 — a large file containing only the well-known EXAMPLE key classifies as
#        exempt (the exact flake shape: big content + example key + exemption).
#   T2 — a real (non-example) AKIA-shaped key FAILS the scan.
#   T3 — an internal grep error aborts the scan as INCONCLUSIVE (exit 2),
#        never a silent pass or a misclassification.
set -u
HERE=$(cd "$(dirname "$0")" && pwd)
SCAN="$HERE/opsec-scan.sh"
PASS=0; FAILED=0
ok()   { echo "  PASS: $1"; PASS=$((PASS+1)); }
bad()  { echo "  ❌ FAIL: $1"; FAILED=$((FAILED+1)); }

# Fixture key material is ASSEMBLED FROM PIECES at runtime — the literal never
# appears in this file (the opsec scan itself greps this script).
EX_AWS=$(printf '%s%s%s' 'AKIA' 'IOSFODNN7' 'EXAMPLE')
EX_SECRET='wJalrXUtnFEMI/K7MDENG/bPxRfiCY'   # canonical documentation example secret fragment (public AWS docs)
EX_KEY_LINE="AWS_ACCESS_KEY_ID=${EX_AWS}"
# T2 real-shaped key: assembled at runtime so this script never carries it contiguously
T2_KEY=$(printf '%s%s' 'AKIA' 'ABCDEFGHIJKLMNOP')

make_repo() {
    R=$(mktemp -d /tmp/opsec-regr.XXXXXX)
    git -C "$R" init -q 2>/dev/null
    git -C "$R" config user.email security@aegisgatesecurity.io
    git -C "$R" config user.name "AegisGate Security"
    echo "$1" > "$R/fixture.txt"
    git -C "$R" add fixture.txt 2>/dev/null
    return 0
}

echo "T1: example key in large file must NOT trip the non-example exemption (the flake shape)"
R1=$(mktemp -d /tmp/opsec-regr.XXXXXX); git -C "$R1" init -q
git -C "$R1" config user.email security@aegisgatesecurity.io; git -C "$R1" config user.name "t"
{ head -c 262144 /dev/zero | tr '\0' 'a'; echo; echo "$EX_KEY_LINE"; echo "secret: $EX_SECRET EXAMPLEKEY"; } > "$R1/fixture.txt"
git -C "$R1" add fixture.txt && git -C "$R1" commit -qm t
(cd "$R1" && env -u BASH_ENV bash "$SCAN" >/dev/null 2>&1)
[ $? -eq 0 ] && ok "large example-key file passes (exit 0)" || bad "large example-key file tripped the scan"

echo "T2: a real AKIA-shaped key must FAIL the scan"
R2=$(mktemp -d /tmp/opsec-regr.XXXXXX); git -C "$R2" init -q
git -C "$R2" config user.email security@aegisgatesecurity.io; git -C "$R2" config user.name "t"
{ echo "$T2_KEY"; } > "$R2/fixture.txt"
git -C "$R2" add fixture.txt && git -C "$R2" commit -qm t
(cd "$R2" && env -u BASH_ENV bash "$SCAN" >/dev/null 2>&1)
[ $? -eq 1 ] && ok "real AKIA key fails the scan (exit 1)" || bad "real AKIA key was NOT caught"

echo "T3: an internal grep error must abort INCONCLUSIVE (exit 2), never misclassify"
R3=$(mktemp -d /tmp/opsec-regr.XXXXXX); git -C "$R3" init -q
git -C "$R3" config user.email security@aegisgatesecurity.io; git -C "$R3" config user.name "t"
echo "harmless content" > "$R3/fixture.txt"
git -C "$R3" add fixture.txt && git -C "$R3" commit -qm t
SHIM=$(mktemp -d /tmp/opsec-regr.XXXXXX)
printf '#!/bin/sh\nexit 2\n' > "$SHIM/grep"; chmod +x "$SHIM/grep"
OUT=$(cd "$R3" && PATH="$SHIM:$PATH" env -u BASH_ENV bash "$SCAN" 2>&1); RC=$?
[ "$RC" -eq 2 ] && echo "$OUT" | grep -q "OPSEC-ABORT" && ok "grep error aborts loudly (exit 2, OPSEC-ABORT)" || bad "grep error did not abort loudly (rc=$RC)"

rm -rf /tmp/opsec-regr.* 2>/dev/null
echo
echo "Regression: $PASS passed, $FAILED failed"
[ "$FAILED" -eq 0 ] || exit 1
exit 0
