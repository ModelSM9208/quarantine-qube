# Security

## Reporting a problem

Please report security issues privately, using "Report a vulnerability" on this
repository's Security tab. Please don't open a public issue.

## What carries security weight here

| File | Why it matters |
| --- | --- |
| `dom0/30-user.policy.snippet` | The real boundary. Decides which qubes can send files into and out of the pipeline. |
| `dvm-scan/bin/qforward` | The gate. Must forward only on a positively clean result, and must never treat a filename as an option, a command or trusted text. |
| `dvm-scan/bin/qscan` | The scan flags. Dropping an `--alert-*` flag turns "couldn't check" back into "clean". |
| `scanner-template/yara-update` | Runs as root in the template. Must verify the hash before opening the download, and validate anything from it that ends up in a path. |

## Threat model, in short

`quarantine` is expected to be compromised eventually. It has no network, holds
nothing of value, and resets at shutdown. `qforward` runs inside it, so it guards
against mistakes, not against an attacker who already controls that qube. dom0
policy and its dialog are what an attacker there cannot bypass.

See "What this does not protect against" in the README.
