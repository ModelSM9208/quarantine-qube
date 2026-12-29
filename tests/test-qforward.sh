#!/usr/bin/env bash
# test-qforward.sh: run qforward and qscan against the real ClamAV and YARA
# engines, with tiny test signatures and a fake qvm-copy-to-vm.
#
# Runs anywhere (no Qubes needed). Needs: clamscan, yara, yarac, python3.
# Usage: tests/test-qforward.sh            exit 0 only if every check passes
#
# Every case gets its own temporary HOME, so cases can't affect each other.
set -u

here=$(cd "$(dirname "$0")/.." && pwd)
QF=${QFORWARD:-$here/dvm-scan/bin/qforward}
QS=${QSCAN_SRC:-$here/dvm-scan/bin/qscan}
for t in clamscan yara yarac python3; do
  command -v "$t" >/dev/null || { echo "missing: $t" >&2; exit 2; }
done
REAL_CLAM=$(command -v clamscan)
REAL_YARA=$(command -v yara)
BASE=$(mktemp -d)
trap 'rm -rf -- "${BASE:?}"' EXIT

CLAM_MARK="PIPELINE-SELFTEST-CLAMAV-7f3a91"
YARA_MARK="PIPELINE-SELFTEST-YARA-9c1e44"
mkdir "$BASE/db"
printf 'Selftest.Clam:0:*:%s\n' \
  "$(printf '%s' "$CLAM_MARK" | od -An -tx1 | tr -d ' \n')" > "$BASE/db/t.ndb"
printf 'rule Selftest_Yara { strings: $a = "%s" condition: $a }\n' "$YARA_MARK" > "$BASE/t.yar"
yarac "$BASE/t.yar" "$BASE/t.yarc" || exit 2

pass=0; fail=0; n=0
ok()  { pass=$((pass+1)); printf 'ok    %s\n' "$1"; }
bad() { fail=$((fail+1)); printf 'FAIL  %s\n' "$1"; printf '%s\n' "$out" | sed 's/^/      | /'; }

# new_case: fresh HOME, stubs and rules. Sets H, IN, RUN, SENT.
new_case() {
  n=$((n+1)); H="$BASE/case$n"; IN="$H/QubesIncoming/downloader"; SENT="$H/sent"
  mkdir -p "$IN" "$H/.local/bin" "$H/rules" "$H/stubs" "$SENT"
  cp "$QS" "$H/.local/bin/qscan"; chmod +x "$H/.local/bin/qscan"
  RUN="$H/qf"; sed "s#/usr/share/yara-rules#$H/rules#" "$QF" > "$RUN"; chmod +x "$RUN"
  cp "$BASE/t.yarc" "$H/rules/forge-full-$(date +%F).yarc"
  # Real engine on the test signature. The age flag needs an official CVD, so
  # the stub drops it unless STALE exists, which simulates old signatures.
  cat > "$H/stubs/clamscan" <<EOF
#!/usr/bin/env bash
[ -e "$H/STALE" ] && { echo "ERROR: Virus database is older than 3 days!"; exit 2; }
a=(); for x in "\$@"; do case "\$x" in --fail-if-cvd-older-than=*) ;; *) a+=("\$x") ;; esac; done
exec "$REAL_CLAM" -d "$BASE/db" "\${a[@]}"
EOF
  cat > "$H/stubs/qvm-copy-to-vm" <<EOF
#!/usr/bin/env bash
[ -e "$H/DENY" ] && { echo "Request refused"; exit 1; }
echo x >> "$H/calls"; echo "\$1" > "$H/dest"; shift; cp -- "\$@" "$SENT/"
EOF
  chmod +x "$H/stubs/"*
}
# go ARGS...: run without a terminal. ans REPLY ARGS...: run on a pty and reply.
go()  { out=$(HOME="$H" PATH="$H/stubs:$PATH" "$RUN" "$@" </dev/null 2>&1); rc=$?; }
ans() {
  out=$(HOME="$H" PATH="$H/stubs:$PATH" python3 -I - "$RUN" "$@" <<'PY'
import os, pty, sys
cmd, reply, args = sys.argv[1], sys.argv[2], sys.argv[3:]
pid, fd = pty.fork()
if pid == 0:
    os.execv(cmd, [cmd] + args)
buf, sent = b"", False
while True:
    try: d = os.read(fd, 4096)
    except OSError: break
    if not d: break
    buf += d
    if not sent and b"[y/N]" in buf:
        os.write(fd, reply.encode() + b"\n"); sent = True
code = os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1])
print(buf.decode(errors="replace")); sys.exit(code)
PY
); rc=$?; }
nsent() { find "$SENT" -type f | wc -l; }
# check NAME WANT_RC WANT_SENT [TEXT]
check() {
  if [ "$rc" -eq "$2" ] && [ "$(nsent)" -eq "$3" ] && { [ $# -lt 4 ] || [[ "$out" == *"$4"* ]]; }
  then ok "$1"; else bad "$1 (rc=$rc want $2, sent=$(nsent) want $3)"; fi
}

# --- refused before scanning ------------------------------------------------
new_case; go;                                   check "no arguments" 2 0 "usage:"
new_case; echo a > "$IN/a"; go bogus;           check "destination not on the allow-list" 2 0 "not an allowed destination"
new_case; go media;                             check "nothing to forward" 2 0 "nothing to forward"
new_case; echo a > "$IN/a"; mv "$H/rules/"*.yarc "$H/gone"; go media
                                                check "no YARA rules" 2 0 "found 0"
new_case; echo a > "$IN/a"; cp "$BASE/t.yarc" "$H/rules/forge-core-2020-01-01.yarc"; go media
                                                check "two YARA rules files" 2 0 "found 2"
new_case; echo a > "$IN/a"; mv "$H/rules/"*.yarc "$H/rules/forge-full-2020-01-01.yarc"; go media
                                                check "YARA rules too old" 2 0 "days old, limit"
new_case; echo a > "$IN/a"; mv "$H/rules/"*.yarc "$H/rules/forge-full-2099-01-01.yarc"; go media
                                                check "YARA rules from the future" 2 0 "in the future"
new_case; echo a > "$IN/a"; touch "$H/STALE"; go media
                                                check "stale ClamAV signatures" 2 0 "pre-flight failed"

# --- scanning ---------------------------------------------------------------
new_case; echo a > "$IN/a"; echo b > "$IN/b c"; go media
check "clean batch is forwarded" 0 2 "FORWARDED 2"
[ "$(wc -l < "$H/calls")" -eq 1 ] && ok "one copy call for the whole batch" || bad "one copy call for the whole batch"
new_case; printf '%s' "$CLAM_MARK" > "$IN/a"; go media; check "ClamAV match" 1 0 "ClamAV: detection"
new_case; printf '%s' "$YARA_MARK" > "$IN/a"; go media; check "YARA match that ClamAV misses" 1 0 "YARA match: Selftest_Yara"
new_case; python3 -I -c '
import sys, zipfile
z = zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED); z.writestr("x", sys.argv[2] + "a" * 500); z.close()
' "$IN/a.zip" "$CLAM_MARK"; go media;           check "ClamAV match inside a compressed zip" 1 0 "ClamAV: detection"
new_case; echo a > "$IN/a"; echo junk > "$(echo "$H"/rules/*.yarc)"; go media
                                                check "corrupt YARA rules refuse" 1 0 "YARA: scanner error"
new_case; truncate -s 2100M "$IN/big"; go media;  check "file over ClamAV's 2 GB ceiling" 1 0 "ClamAV:"
new_case; mkdir "$IN/dir"; echo a > "$IN/dir/a"; go media; check "folders are refused" 1 0 "not a regular file"
new_case; ln -s /etc/hosts "$IN/link"; go media;  check "symlinks are refused" 1 0 "not a regular file"
new_case; echo a > "$IN/a"; touch "$H/DENY"; go media; check "dom0 denial is reported" 1 0 "FAILED to forward"
new_case; echo a > "$IN/a"; mkdir -p "$H/QubesIncoming/other"; echo b > "$H/QubesIncoming/other/a"; go media
                                                check "duplicate names, no terminal" 1 0 "duplicate filename"

# --- one bad file: the operator decides -------------------------------------
mixed() { new_case; echo a > "$IN/a"; printf '%s' "$CLAM_MARK" > "$IN/b"; }
mixed; go media;                                check "mixed batch, no terminal: refuse all" 1 0 "no terminal"
mixed; ans "" media;                            check "mixed batch, Enter: refuse all" 1 0 "operator declined"
mixed; ans y media;                             check "mixed batch, y: only the clean file" 1 1 "FORWARDED 1"

# --- hostile input ----------------------------------------------------------
new_case
echo 1 > "$IN/@"; echo 2 > "$IN/*"; echo 3 > "$IN/--remove"; echo 4 > "$IN/-d"
echo 5 > "$IN/x]\$(touch $(printf '%s' PWNED))"; echo 6 > "$IN/a b\`id\`"
(cd "$H" && HOME="$H" PATH="$H/stubs:$PATH" "$RUN" media </dev/null > "$H/o" 2>&1); rc=$?; out=$(cat "$H/o")
check "shell and option characters in names" 0 6
[ -e "$H/PWNED" ] && bad "filename was executed" || ok "no filename is executed"
new_case; printf '%s' "$CLAM_MARK" > "$IN/$(printf 'e\033[2Jvil')"; go media
if [ "$rc" -ne 1 ] || [[ "$out" == *$'\033'* ]]; then bad "escape sequences in names are neutralised"; else ok "escape sequences in names are neutralised"; fi
new_case; echo a > "$IN/a"; printf '%s' "$CLAM_MARK" > "$IN/.hidden"; go media
                                                check "hidden files are scanned, not skipped" 1 0 ".hidden"
new_case; echo one > "$IN/1"; echo two > "$IN/2"
cat > "$H/stubs/yara" <<EOF
#!/usr/bin/env bash
case "\$3" in */2) echo swapped > "$IN/1" ;; esac
exec "$REAL_YARA" "\$@"
EOF
chmod +x "$H/stubs/yara"; go media;             check "file swapped after its scan" 1 0 "changed after"

echo; echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
