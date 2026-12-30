# coldcleaner

Coldcleaner previews disk savings in coding-agent workspaces, retires finished Git worktrees and archives scratch folders. It runs locally or over SSH on Linux, macOS and Windows.

> **What it never touches**
>
> - Paths outside your configured cleanup scope. Other folders appear only in reports.
> - Anything a scheduled job uses (cron, systemd, launchd or Windows Task Scheduler).
> - Open files, their parent folders, and workspaces a running program or coding agent uses, including T3 Code (a desktop app that runs coding agents), Codex, Claude Code, Cursor, OpenCode, Antigravity and Windsurf.
> - Any folder with a `.keep-local` file, an active `.coldcleaner-lease`, or an active CLI lease (`coldcleaner lease list`).
> - System, personal and cloud-drive folders, Obsidian vaults and a host's `protected` list ([list](docs/reference.md#protections-in-detail)).
> - Open pull requests. Git work that is not on GitHub stays local unless you approve a verified archive of that worktree.
> - Anything changed recently: 7 days with the example rules.
> - GitHub itself (no force-push, no new repositories), virtual machines, containers and Docker volumes.
> - Package caches (`.cache`, `.npm`, `.cargo`, `.bun`, `npm-cache`, `pip-cache`, `uv-cache`, `go-build`, `node-compile-cache`). Only explicitly supported agent cache files can be archived from `~/.cache`.
>
> Cleanup requires `--apply` **and** a tier in `live`. The example enables none.

## Install

For local previews without Python, [use the Rust CLI](docs/native.md).

The full controller needs Python 3.14 or newer. [uv](https://docs.astral.sh/uv/) downloads it automatically. Install uv if needed, then open a new terminal.

```sh
curl -LsSf https://astral.sh/uv/install.sh | sh
```

Cleanup needs `zstd`, `git`, `lsof`, `crontab` and, on Linux, `systemctl --user`. Pull request checks need `gh` (`gh auth login`). See [other install methods](docs/reference.md#other-ways-to-install).

No telemetry. Network: optional `gh` checks (auth status, PRs, branches) and `git ls-remote` to GitHub, plus SSH to any remote host configured with `ssh` (including `--host`, `--to-host`, `reclaim_hosts`, and `collect_hosts`).

## Quick start (one machine)

```sh
uv tool install git+https://github.com/coldstack-dev/coldcleaner@v0.3.3
mkdir -p "${XDG_CONFIG_HOME:-$HOME/.config}/coldcleaner"
[ -e "${XDG_CONFIG_HOME:-$HOME/.config}/coldcleaner/rules.toml" ] || { curl -fsSL https://raw.githubusercontent.com/coldstack-dev/coldcleaner/v0.3.3/rules.example.toml -o "${XDG_CONFIG_HOME:-$HOME/.config}/coldcleaner/rules.toml.part" && mv "${XDG_CONFIG_HOME:-$HOME/.config}/coldcleaner/rules.toml.part" "${XDG_CONFIG_HOME:-$HOME/.config}/coldcleaner/rules.toml"; }
coldcleaner doctor
coldcleaner reclaim --host local
```

1. `uv tool install` adds the v0.3.3 command to `~/.local/bin` (from a clone, run `uv tool install .`).
2. Download the example to `~/.config/coldcleaner/rules.toml` (or `$XDG_CONFIG_HOME/coldcleaner/rules.toml`). Existing files are kept.
3. `doctor` reports PASS or FAIL per prerequisite (`--json` for structured output) and exits 1 if any fail. Failed process, scheduler or open file checks keep folders out of the plan.
4. `reclaim --host local` writes a dry-run report with proposed actions, skip reasons, disk use and estimated savings.

**From a source install on Linux or macOS**, try `coldcleaner reclaim --agents`. It discovers agent checkouts offline without a rules file. [Dehydrate build outputs or archive unfinished work](docs/reference.md#idle-agent-workspaces) with individual approvals and verified recovery. [Windows](docs/reference.md#windows-and-wsl) requires explicit PowerShell rules and supports ordinary worktrees and archives only.

## Try it on a throwaway folder

The example rules list no folders, so the first dry run shows `would free 0.00 GiB`. To see a non-zero plan without touching real data, create a unique temporary folder and dry-run a rules copy against it:

```sh
DEMO="$(mktemp -d "$HOME/coldcleaner-demo.XXXXXX")"
mkdir -p "$DEMO/items/old" && dd if=/dev/zero of="$DEMO/items/old/sample.bin" bs=1048576 count=10 2>/dev/null
touch -t 202001010000 "$DEMO/items/old/sample.bin" "$DEMO/items/old"
sed "s|^archive = \[\]|archive = [\"$DEMO/items/*\"]|" "${XDG_CONFIG_HOME:-$HOME/.config}/coldcleaner/rules.toml" > "$DEMO/rules.toml"
coldcleaner reclaim --host local --rules "$DEMO/rules.toml"
```

Open the printed report to see `$DEMO/items/old` proposed as `would archive and remove` (configure [Sudo](#sudo) first if process checks skip it). Nothing is deleted; clean up with `rm -rf "$DEMO"`.

## Host-local policy

Before enabling cleanup, create `~/.config/coldcleaner/local.json` on each host. It allows worktrees under `roots` and folders matching `archive` globs; without it, every candidate is kept.

```json
{"roots": ["~/projects"], "archive": ["~/projects/*/.scratch"]}
```

## Sudo

On Linux and macOS, non-root users need passwordless `sudo -n` for process checks; otherwise candidates are skipped with `IN USE: process inventory needs passwordless sudo (see README#sudo)`. If an unprivileged container reports `process inventory incomplete: /proc not readable`, run coldcleaner on its host.

On Linux, install the read-only scan from the repository folder (repeat after upgrades):

```sh
python3 -c 'import coldcleaner.reclaim_probe as p; print(p.PROC_SCAN, end="")' | sudo install -D -m 0644 /dev/stdin /usr/local/libexec/coldcleaner-proc-scan.py
```

This needs Python 3.14; with uv, replace `python3 -c` with `"$(uv tool dir)/coldcleaner/bin/python" -c`. For remote hosts, pipe into `ssh HOST 'sudo install -D -m 0644 /dev/stdin /usr/local/libexec/coldcleaner-proc-scan.py'`.

Add this rule with `sudo visudo -f /etc/sudoers.d/coldcleaner`, replacing `alice` with the user and `/usr/bin/python3` with that host's `command -v python3` ([`coldcleaner-rs` needs its own rule](docs/native.md#linux-process-inventory)):

```text
alice ALL=(root) NOPASSWD: /usr/bin/python3 -I /usr/local/libexec/coldcleaner-proc-scan.py /proc
```

On macOS, the check runs `lsof` and `ps`:

```text
alice ALL=(root) NOPASSWD: /usr/sbin/lsof -nP -Fn, /bin/ps -axww -o command\=
```

## Turn cleanup on

`coldcleaner init` asks six policy questions and backs up edited rules (`coldcleaner init --yes` keeps current settings without prompting and selects no new paths).

Open your rules file:

1. Under `[hosts."local"]`, set `roots` to folders holding Git repositories, e.g. `roots = ["~/projects"]`.
2. Set `archive` to scratch or temp folders to archive once idle, e.g. `archive = ["~/projects/*/.scratch"]`.
3. Set `nas_root` to the archive folder on a NAS (network-attached storage) or a second drive named in `local_archive_mount` ([Archive storage](docs/reference.md#archive-storage)).
4. Set a live tier, e.g. `live = ["archive"]`. Run `coldcleaner check-rules` and `coldcleaner doctor --host local` (both accept `--json`). Resolve failures, then run `coldcleaner reclaim --host local`.
5. Review the printed dry-run report to verify proposed actions and skip reasons.
6. Run `coldcleaner reclaim --host local --apply --i-reviewed REPORT` with that report path. Confirm `Mode: apply` before scheduling.

`--apply` requires a live tier and a current-rules dry run per host. Worktree cleanup uses `gh` to verify published commits and pull requests.

| `live` entry | What it removes | When |
| --- | --- | --- |
| `worktree` | Git worktrees under `roots` (`git worktree remove`, then the local branch) | Commits are on GitHub, branch is merged or PR closed, idle 7 days. Ignored files are archived first. |
| `archive` | Folders listed in `archive` | Idle 7 days. Archived to `nas_root` and every file's SHA-256 verified before deletion. |

The example's `wait_period_days = 7` sets both waits. [Without it](docs/reference.md#cleanup-policy-options), archives wait 4 days (7 in system temp) and merged worktrees 1.

Recover archives with `coldcleaner find TERM` and `coldcleaner restore ID` (refuses existing destinations). Use `coldcleaner verify-archives --deep` to check integrity without extracting files. See the [archive commands](docs/reference.md#commands).

## Review a cleanup plan in the terminal

1. Preview with `coldcleaner reclaim --host local --approved-only`.
2. Review with `coldcleaner triage --host local --approved-only --interactive --apply`.
3. Process approvals with `coldcleaner reclaim --host local --approved-only --apply`.

For text or JSON previews and named GitHub remotes, see the [command reference](docs/reference.md#commands).

## Run it every night

Once a live run looks right, schedule `coldcleaner reclaim --apply` daily with systemd on Linux or cron on macOS ([docs/reference.md](docs/reference.md#run-it-every-night)). After a rules change, the nightly records a dry run for uncovered hosts and reports attention, so the next run can apply.

Text-mode exit codes are `0` for completion, `1` for failure or full SSH outage, `2` for refusal and `3` for attention (partial scans, denied GitHub access, isolated SSH outage, missing apply coverage, disk `>= alert_pct` or `>= 1 GiB` skipped by deletion limits).

With `--json`, `reclaim`, `status`, `doctor`, `check-rules`, `verify-archives`, `report-diff`, `reflink` and `worktree` return [versioned JSON](docs/reference.md#calling-it-from-another-tool). `coldcleaner mcp` serves read-only tools over stdio, including `cleaner_verify_archives` and `cleaner_report_diff`.

`coldcleaner reflink` deduplicates identical clean files across active Git worktrees in-place with Linux `FIDEDUPERANGE` (Btrfs/XFS). macOS APFS reports duplicates in dry-run only (`--apply` is an `unsupported` no-op); other filesystems return `unsupported`. Dry-run by default; add `--apply` and `--json`.

`coldcleaner worktree PATH` creates a Git worktree and clones ignored folders such as `node_modules` with Linux `FICLONE` or APFS `clonefile`. Dry-run by default.

### Hold a path with a TTL lease

Scripts and coding agents can claim a time-bounded lease so cleanup skips a path, its contents and its parent folders until the TTL expires or the lease is released (stored in `~/.local/state/coldcleaner/leases.json`, no rules file required):

```sh
coldcleaner lease acquire /path/to/worktree --ttl 4h --reason "running migration"
coldcleaner lease renew /path/to/worktree --ttl 8h
coldcleaner lease list
coldcleaner lease release /path/to/worktree
```

Durations accept positive combinations of `s`, `m`, `h`, `d` and `w` (for example `30m`, `4h`, `2d`, `1w`). Symlinks, `..` traversal and invalid durations fail closed. Expired leases are ignored automatically; add `--json` for machine-readable output.

## More

[docs/reference.md](docs/reference.md) covers every command, SSH, local-drive archiving, [ranked proposals and holds](docs/reference.md#reports), JSON output, protections and [cleanup policy options](docs/reference.md#cleanup-policy-options). Every command accepts `--rules PATH`, `--host NAME` selects one host, `--help` describes options, and `coldcleaner --version` prints the version.

## Limitations

When any safety check fails, coldcleaner keeps the item. Projects with nested repositories need manual review. Tests use fake hosts, so dry-run every new configuration before `--apply` ([docs/reference.md](docs/reference.md#limitations)).

## Development

Linux tests need Python 3.14+, Git, tar, zstd and [Rust](docs/native.md#build-and-copy).
Without a local registry, run `cargo fetch --locked --manifest-path rust/Cargo.toml` before going offline.

```sh
python3 -m unittest discover -s tests -v
```

See `CONTRIBUTING.md`, `SECURITY.md` and `LICENSE`.
