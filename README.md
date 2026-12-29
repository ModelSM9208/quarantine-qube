# A quarantine pipeline for downloaded files on Qubes OS

## What this builds

This guide sets up a chain of qubes that every downloaded file has to pass through before it reaches a qube you care about:

```
downloader  →  quarantine  →  destination
(network)      (no network,   (media, tts, ...)
               ClamAV + YARA)
```

I wanted to stop leaving downloads untested. Scanning in the qube that downloaded the file is the obvious way, and the wrong one: scanners parse hostile input, and a scanner that gets exploited while it has a network can send data out and still tell you the file is clean.

**What you end up with:**

- `downloader`, a disposable with network access. It is the only way into the pipeline.
- `quarantine`, a disposable with **no network at all**, where ClamAV and YARA scan the file.
- `qforward`, one command (or menu entry) that scans a whole batch and forwards it only if both scanners say clean. "I couldn't finish" counts as a no.
- dom0 policy that makes this the only route: `downloader` can send only to `quarantine`, and `quarantine` can send only to the destinations you list.
- Scanners that refuse to run on stale signatures, so a forgotten update can't quietly pass a file.

**A clean scan does not mean a file is safe.** It means no known signature matched. A publisher's signature or checksum is always better evidence; check it first when there is one. This pipeline is for everything else, and as a second opinion.

## Repository layout

```
dvm-scan/           goes in dvm-scan's home, which every quarantine boot inherits
  bin/              qscan (the ClamAV flags) and qforward (the gate)
  applications/     menu launchers, one per destination
scanner-template/   goes in the template: yara-update, freshclam settings, a dnf hook
dom0/               policy lines to read and type into dom0 BY HAND; never scripted
tests/              27 checks for qforward, against the real scanners
docs/               allowed_signers, for verifying this repo
```

No signatures or rules are committed. Fetch them from their sources and verify them there.

## Quick start (if you already know Qubes)

1. Clone a Fedora minimal template to `scanner-template`. Install `clamav clamav-update yara unzip libdnf5-plugin-actions`.
2. Point `freshclam` at the updates proxy and run it. Install YARA rules with `yara-update`.
3. Create `dvm-scan` (disposable template, no network), then `quarantine` and `downloader` (named disposables).
4. Copy `dvm-scan/bin/*` to `dvm-scan`'s `~/.local/bin/` and the launchers to `~/.local/share/applications/`.
5. Add the policy lines in dom0, lint them, and test the denials.
6. Run EICAR through it.

Every step is explained below.

## Verify this repo

Commits and release tags are signed with a hardware-backed SSH key (YubiKey, `ED25519-SK`). Verifying needs `git` 2.34 or newer and OpenSSH 8.2 or newer, not a YubiKey.

| Key | Fingerprint |
| --- | --- |
| Primary | `SHA256:WZ8RsukLaYSwTNfyJARtl3iCkrG1NwssLQz9Ua2SFG0` |
| Backup | `SHA256:TGdDUwtM+1BSnnavaCLOv9RsE2wc7WWqecGwh+Ki/fM` |

`docs/allowed_signers` ships inside this repo, so on its own it proves nothing: anyone who could tamper with the code could swap the keys too. Compare it with the keys GitHub holds for my account. Both commands should print the same two keys:

```sh
curl -s https://api.github.com/users/ModelSM9208/ssh_signing_keys \
  | grep -o 'sk-ssh-ed25519@openssh.com [A-Za-z0-9+/=]*'
awk '{print $3, $4}' docs/allowed_signers
```

If they match, verify the tag from the root of your clone:

```sh
git config gpg.ssh.allowedSignersFile "$PWD/docs/allowed_signers"
git verify-tag v1.0
```

You want `Good "git" signature` with one of the fingerprints above. Anything else: don't use these files, and report it as described in [SECURITY.md](SECURITY.md).

## Architecture and threat model

| Qube | Type | Network | Job |
| --- | --- | --- | --- |
| `scanner-template` | Template | updates proxy only | Holds the scanners, signatures and rules |
| `dvm-scan` | Disposable template | none | Holds the scripts. Never opens a file |
| `quarantine` | Named disposable | none | Scans. Everything in it is gone at shutdown |
| `downloader` | Named disposable | yes | Fetches files. The only entry point |
| `media` | AppVM | none | Example destination |

**The design assumes the scanner will be compromised one day.** So the qube that parses hostile files has no network, holds nothing worth stealing, and forgets everything at shutdown.

**Why named disposables?** An ordinary disposable gets a random name each time, so policy can't refer to it. A named one resets on every boot but keeps its name.

**Three separate things stand between a bad file and the destination:**

1. The scanners, which catch known malware.
2. `qforward`, which refuses anything not positively clean. It protects you from your own mistakes. It is **not** a security boundary: a compromised `quarantine` can skip it.
3. dom0 policy, which `quarantine` cannot touch. The last hop is `ask`, so nothing reaches a destination without a dialog. **If that dialog appears when you didn't start a transfer, deny it, shut `quarantine` down, and distrust everything it scanned that session.**

### What this does not protect against

- New or targeted malware. Signatures only know what someone has already reported.
- Files that exploit a media player or document viewer. Scanners barely cover these.
- YARA doesn't unpack archives. For anything compressed, ClamAV is the only layer looking inside.
- Files of 2 GB and up. ClamAV can't scan them, so they are always refused. Rely on the publisher's signature instead.
- A compromised dom0, template or rule source.

## Tested with

Qubes OS R4.3, a Fedora 44 minimal template, ClamAV 1.4.7, YARA Forge `full` rules. The test suite was also run against ClamAV 1.5.5 and YARA 4.5.0.

## Step 1: Build `scanner-template`

In dom0:

```
qvm-clone fedora-44-minimal scanner-template
qvm-run -u root scanner-template xterm
```

Minimal templates have no `sudo`, so that root terminal is how you work in it. There:

```
dnf install clamav clamav-update yara unzip libdnf5-plugin-actions
```

### 1.1 ClamAV signatures

The template has no network, so `freshclam` can't reach its servers directly. `dnf` works because Qubes points it at an updates proxy on `127.0.0.1:8082`. Give `freshclam` the same address: apply [`scanner-template/freshclam.conf.snippet`](scanner-template/freshclam.conf.snippet) to `/etc/freshclam.conf`, then run `freshclam`.

`WARNING: Can't query current.cvd.clamav.net` is normal: there is no DNS in a template, and it falls back to HTTP.

If you chose updates over Tor when installing Qubes, this goes through `sys-whonix`. The first download takes a few minutes.

### 1.2 A backup for when you forget

Run `freshclam` by hand before each session. As a safety net, copy [`scanner-template/freshclam.actions`](scanner-template/freshclam.actions) to `/etc/dnf/libdnf5-plugins/actions.d/`, and dnf will run it after every transaction.

It only fires when dnf installs or updates something, so it can't be the main mechanism. The real protection is that scans fail when signatures are more than 3 days old.

To check it, run `dnf reinstall file` and look for a new entry in `/var/log/freshclam/freshclam.log`.

### 1.3 YARA rules

I use [YARA Forge](https://github.com/YARAHQ/yara-forge), which collects public rules and filters them into three tiers: `core`, `extended` and `full`. `full` catches the most and raises the most false alarms. Start with `core` if you'd rather not chase those.

Copy [`scanner-template/yara-update`](scanner-template/yara-update) to `/root/` and make it executable. Then, for each new release:

```
curl -L --fail --proxy http://127.0.0.1:8082 -o rules.zip \
  https://github.com/YARAHQ/yara-forge/releases/download/<TAG>/yara-forge-rules-full.zip
/root/yara-update rules.zip <SHA-256 from the release page>
```

Read the hash from the release page in a **different** qube and type or paste it in. The script won't install a file that doesn't match.

It compiles the rules, tests them, and only then replaces the old ones. The release date goes into the filename (`forge-full-2026-12-20.yarc`), read from the rules themselves, so recompiling old rules can't make them look new. `qforward` refuses rules more than 30 days old.

After dnf updates `yara`, compiled rules may stop loading. Run `/root/yara-update --recompile`.

Two places **not** to put rules: `/usr/local` in the template, because app qubes keep their own copy of it and never see your updates; and `/var/lib/clamav`, because ClamAV tries to load YARA files it finds there and supports only part of the language.

**Shut the template down when you're done.** Other qubes only see its changes after that.

## Step 2: Create the qubes

In dom0:

```
# the disposable template: no network, and room to unpack archives
qvm-create --class AppVM --template scanner-template --label red dvm-scan
qvm-prefs dvm-scan template_for_dispvms True
qvm-prefs dvm-scan netvm ''
qvm-prefs dvm-scan default_dispvm ''
qvm-volume resize dvm-scan:private 20GiB

# the scanning qube
qvm-create --class DispVM --template dvm-scan --label red quarantine
qvm-prefs quarantine netvm ''
qvm-prefs quarantine memory 800
qvm-prefs quarantine maxmem 8000

# the download qube
qvm-create --class DispVM --template default-dvm --label red downloader
```

**Check two properties on every offline qube**, `quarantine`, `dvm-scan` and each destination:

```
qvm-prefs quarantine netvm             # must be None
qvm-prefs quarantine default_dispvm    # must be offline too, or empty
```

The second one is easy to miss. By default, any qube may start its default disposable without asking. If that disposable has a network, a compromised "offline" qube can use it to send data out. `quarantine` should show `dvm-scan`, which is offline.

**Prove `quarantine` is offline** from inside it. Failed DNS isn't proof; a missing network interface is:

```
ls /sys/class/net                                   # only: lo
timeout 3 bash -c '</dev/tcp/1.1.1.1/443'           # Network is unreachable
```

## Step 3: Install the scripts

In **`dvm-scan`**, not `quarantine`, which forgets everything:

```
mkdir -p ~/.local/bin ~/.local/share/applications
# copy dvm-scan/bin/* and dvm-scan/applications/* from this repo there
chmod +x ~/.local/bin/qscan ~/.local/bin/qforward
```

Shut `dvm-scan` down and restart `quarantine`. For the menu entries, run `qvm-sync-appmenus dvm-scan` in dom0 and add them in `quarantine`'s settings. If a launcher doesn't open a terminal, change its line to `Exec=xterm -e env QFORWARD_PAUSE=1 /home/user/.local/bin/qforward <destination>`.

`qforward` only accepts destinations on its own list, `tts` and `media` as shipped. Change the `case` line near the top to match yours.
[tts qube](https://github.com/ModelSM9208/tts-qube)

**Only start `dvm-scan` to change its configuration.** Never open a downloaded file there: whatever happens to it is copied into every future `quarantine`.

## Step 4: dom0 policy

Add the lines in [`dom0/30-user.policy.snippet`](dom0/30-user.policy.snippet) to `/etc/qubes/policy.d/30-user.policy`, typed by hand. Then run `qubes-policy-lint` on the file before you test anything.

A policy file with a syntax error can break far more than the line you added. Mine took the clipboard down with it. Keep a second dom0 terminal open so you can always undo.

- **`downloader` → `quarantine` is `allow`.** `quarantine` exists to receive hostile files, so a dialog there adds nothing.
- **`quarantine` → `media` is `ask`.** That dialog is your alarm.
- **`qubes.OpenInVM` gets its own lines.** "Open in another qube" also moves a file, and by default any qube can ask to do it. Without these lines it skips the whole pipeline.

## Step 5: Prove it works

Download the four EICAR test files from [eicar.org](https://www.eicar.org/download-anti-malware-testfile/) in `downloader`. They are harmless, and every scanner detects them on purpose. Then, in `downloader`:

```
qvm-copy-to-vm quarantine ~/Downloads/eicar*
```

And in `quarantine`:

```
qforward media; echo "exit $?"
```

| Test | Expect |
| --- | --- |
| The four EICAR files, zips included | 4 refused, exit 1 |
| A harmless text file | Clean, then a dom0 dialog |
| `downloader` → any qube but `quarantine` | Denied |
| Any other qube → `quarantine` | Denied |
| `qvm-open-in-vm` and `qvm-open-in-dvm` from `downloader` and `quarantine` | Denied |
| Plain `qvm-copy` in `quarantine` | Denied: `qforward` is the only way out |

To test YARA on its own, you need something ClamAV misses. This worked for me with the `full` rules:

```
{ echo padding; cat ~/QubesIncoming/downloader/eicar.com; } > ~/padded.txt
qforward media ~/padded.txt
```

You can run the script's own tests anywhere, without Qubes: `tests/test-qforward.sh`.

## Daily use

1. Update signatures: in `scanner-template`, run `freshclam`, then shut it down.
2. Start `downloader`, fetch the files, and check any published signature or checksum.
3. `qvm-copy-to-vm quarantine <files>`
4. In `quarantine`, run `qforward <destination>` or click its menu entry.
5. Shut both down.

**Use one session per destination.** With no filenames, `qforward` sends everything waiting in `QubesIncoming`.

If some files fail, `qforward` lists them and asks whether to send the clean ones. Pressing Enter means no.

| Exit code | Meaning |
| --- | --- |
| 0 | Everything was forwarded |
| 1 | Something was refused, declined or denied |
| 2 | Refused before scanning: usage, destination, stale signatures or rules |

For archives, unpack them in `quarantine` and forward the contents. Both scanners then see the real files, and the destination never has to open the archive.

## Gotchas

- **`man clamscan` isn't there.** Minimal templates have no manual pages. Use `clamscan --help`.
- **ClamAV assumes files over its limits are clean.** That is its documented default. `--alert-exceeds-max` turns those into detections, and it is the most important flag in `qscan`.
- **`yara` exits 0 even when a rule matches.** Checking only its exit code would forward every match.
- **`/tmp` in a qube is fixed at 1 GB**, whatever its memory, so `qscan` unpacks archives in the home folder.
- **A nested zip can trigger YARA's `DELIVRTO_SUSP_CONCAT_ZIP_Nov24`.** The likely reason is that a zip inside a zip resembles the trick that rule looks for.
- **`qvm-copy-to-vm` suggests using `qvm-copy`.** Ignore it. The script names its target on purpose.

## Ideas for later

- A `transcode` disposable between `quarantine` and `media`, so the original video file never reaches a persistent qube.
- Looking up a file's SHA-256 online from another qube. Only the hash leaves, never the file.
- A second scanner stage with a different engine.

## Files

| Path | Goes where |
| --- | --- |
| [`dvm-scan/bin/qscan`](dvm-scan/bin/qscan) | `dvm-scan`: `~/.local/bin/` |
| [`dvm-scan/bin/qforward`](dvm-scan/bin/qforward) | `dvm-scan`: `~/.local/bin/` |
| [`dvm-scan/applications/`](dvm-scan/applications) | `dvm-scan`: `~/.local/share/applications/` |
| [`scanner-template/yara-update`](scanner-template/yara-update) | `scanner-template`: `/root/` |
| [`scanner-template/freshclam.conf.snippet`](scanner-template/freshclam.conf.snippet) | `scanner-template`: into `/etc/freshclam.conf` |
| [`scanner-template/freshclam.actions`](scanner-template/freshclam.actions) | `scanner-template`: `/etc/dnf/libdnf5-plugins/actions.d/` |
| [`dom0/30-user.policy.snippet`](dom0/30-user.policy.snippet) | dom0: into `/etc/qubes/policy.d/30-user.policy`, by hand |
| [`tests/test-qforward.sh`](tests/test-qforward.sh) | Anywhere with ClamAV and YARA installed |

## License

The scripts and documentation here are MIT licensed (see [`LICENSE`](LICENSE)). ClamAV, YARA, their signatures and the YARA Forge rules are not included and carry their own licenses.
