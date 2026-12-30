# coldcleaner reference

The [README](../README.md) covers installing, the one-machine quick start and turning cleanup on. This page has the details.

## Other ways to install

`pipx install .` works when Python 3.14 is installed. Inside an active Python 3.14 virtual environment, pip installs it too:

```sh
python3 -m pip install .
```

With Python 3.14 as `python3`, you can also run it from the repository folder without installing:

```sh
python3 -m coldcleaner --help
```

Under an older Python it exits 2 with `coldcleaner needs Python 3.14+ (found 3.12)` before doing anything. `python3 -m coldcleaner --version` prints the version from `pyproject.toml` (an installed copy prints its package version). Releases are tagged `v<version>`. Coldcleaner uses only Python's standard library.

## The rules file

An installed copy reads `~/.config/coldcleaner/rules.toml` (or `$XDG_CONFIG_HOME/coldcleaner/rules.toml`). Running from a repository folder that has its own `rules.toml` uses that file. Every command accepts `--rules PATH` to read another file. It must be a regular file (or a symlink to one) of at most 1 MiB. Pipes, sockets and devices are refused.

The example writes reports to `~/.local/state/coldcleaner/reports` and sets `nas_root` to `~/.local/share/coldcleaner/archive`, so a dry run works as any user. Archiving refuses until `nas_root` is on network storage or under `local_archive_mount` ([Archive storage](#archive-storage)), and `reclaim --apply` exits 2 without touching any host while `nas_root` does not exist. The example has one local host, `live = []`, and no cleanup paths.

### Hosts

Each `[hosts.<name>]` table needs `kind` (`posix`, `powershell` or `wsl`) and accepts `ssh` (an SSH destination) and `distro`. A `posix` host without `ssh` runs on a POSIX controller. A `powershell` host without `ssh` runs on a Windows controller. Other hosts need `ssh`. `reclaim --host HOST --local` and `doctor --host HOST --local` require the selected host kind to match the controller. The example file has commented remote POSIX and Windows hosts. `reclaim_hosts` lists the hosts that `reclaim` cleans by default; without it, every configured host except WSL.

Rules files written before hosts moved into configuration are refused until every host table declares `kind`. Add `ssh = "<destination>"` to each remote host, because a table without `ssh` runs on this machine.

Remote macOS hosts need Bash 3.2 and Python 3.9 or newer. Native Windows uses PowerShell. Compression always happens on the controller.

Use `collect_hosts` for remote POSIX hosts that write separate local reports. Each host needs `ssh` and a host-local `report_dir`. Adding a host to `collect_hosts` removes it from the default reclaim targets, even when `reclaim_hosts` still lists it.

After the default `reclaim --apply` scan, the controller reads each host's newest local report over SSH and stores a copy under `fleet/collected/<host>/` in the controller report directory. `fleet/summary.md` names the latest copies and includes the apply reports. The controller imports only action fields printed in the report. If collection fails, the controller keeps the last copy, records the failure in the run report, and exits 1.

A host can list `shared_roots` for shared disk folders such as `/srv/shared`. A scheduler reference to that folder protects the folder itself; references to its children still protect those children.

To measure owner-managed queues, locks and outputs, set `report_only = { local = ["~/.local/state/jobs-*"] }` before the first host table. Replace `local` with a configured POSIX host name. Use a literal absolute or home path, optionally ending in one `*` after a name prefix. Keep the patterns separate from each other, protected folders, `roots` and `archive`. Matching directories receive no item IDs and count toward no savings. Both `reclaim` and `reflink` protect them, even with explicit reflink paths.

A linked parent or match, unreadable tree or time limit makes this inventory incomplete. The run fails with text exit 1 or JSON exit 2 and cannot satisfy that host's dry-run requirement. Check the coverage notes and repeat the preview. Review sizes with the owner before changing retention.

## What reclaim removes

`coldcleaner reclaim` cleans the `reclaim_hosts` (or one `--host`). `--host H --local` runs host H on this machine without SSH, as each Linux host's own `coldcleaner-local` timer does; H must be a `posix` host and gets the same output-path checks as a host without `ssh`. It is a dry run unless you add `--apply`, and `--apply` acts only on tiers listed in `live`. Each report records `Rules: sha256 <hash>` of the rules file bytes. A `reclaim` dry run also writes `Reclaim dry run complete for: <hosts>`, naming each host that ran without errors. Each host can apply only after its dry run completes with the current rules hash. Reports in `report_dir` (or `--report-dir`) add up. If no selected hosts have a matching report, `--apply` cleans nothing, records a dry run for all of them and reports attention (text exit 3, JSON exit 1). With partial coverage it applies the covered hosts and dry-runs the rest. Reports from the removed `run` command and failed hosts never count. `--i-reviewed REPORT` requires that one report to cover every selected host and match the current rules hash, or exits 2. WSL and package caches are out of scope. A rules file with a `cache` or `cache_tools` table, `cache_idle_days` or `cache` in `live` is rejected with `removed; caches are out of scope`.

**Worktrees** (`worktree` tier). Git worktrees under the host's `roots`. A worktree is removed only after a fresh check against GitHub shows that its current head is published and either merged or the head of a closed pull request. The example's [`wait_period_days = 7`](#cleanup-policy-options) makes both kinds wait 7 idle days. Without that setting, a merged worktree must be idle 1 day (or `worktree_idle_days`, if lower), and one whose pull request was closed without merging must be idle `worktree_idle_days` (7 in the example). Coldcleaner runs `git worktree remove` and deletes the local branch, unless the worktree is detached or another worktree has that branch checked out. Ignored files inside are archived first, with a Git recovery bundle, so a full restore recreates a usable repository. A worktree held only for uncommitted, unpushed or unmerged work (no stash and no open pull request) that has been idle `abandoned_idle_days` (default 30) is listed as an approval-gated plan item. Once approved, its whole tree and a recovery bundle of HEAD and its reflog are archived and verified, the worktree is removed, and the local branch is kept; `restore ID` brings back the dirty files. Stated limit: the checkout is hashed and its Git state rechecked after it is renamed aside, then a last process scan runs before deletion. A process that writes into the renamed folder and exits during that scan, or a stash created elsewhere in the repository during it, is not seen; new file bytes from that write are deleted without an archived copy (a new stash survives). This needs a writer that starts after 30 idle days, finds the hidden renamed folder and exits within one scan.

For the `worktree` tier, list a POSIX host in `agent_worktree_hosts` to enable a three-day minimum idle window for its local runs. This covers registered linked worktrees under the home folder's `worktrees`, `.t3/worktrees`, `.codex/worktrees` and project `.worktrees` directories when archiving to network storage and copy verification are enabled. Both file activity and changes to the worktree's Git HEAD, index or HEAD reflog restart the idle window. An unsettled agent thread, a running process, an open PR, staged changes or any existing protection keeps the checkout. Unfinished work still requires approval. A `config.worktree` file, an intent-to-add entry or resolve-undo data also holds an agent worktree, even when merged. A Git tree cannot reproduce these local settings or index flags. The longer cold-archive wait applies only to unfinished work.

The `worktree` tier’s agent archive keeps tracked and nonignored untracked files, including source inside build directories. It omits ignored files under virtual environments, `node_modules`, `__pycache__`, `target`, `build`, `dist` and recognized tool cache directories. These directories still undergo the full protection scan. Internal symlinks restore as links. Absolute internal links restore relative to the recovered tree. A link resolving outside the checkout holds the whole worktree, including a virtual environment linked to a system interpreter. The verified bundle contains HEAD, unique reflog commits and every stash commit. Restore exposes the additional commits under `refs/coldcleaner/reflog/<sha>`. Use `git stash apply <sha>` to recover a stash. Git removes the verified, renamed worktree and its own registration together.

**Rebuildable caches** (`rebuild` tier, opt-in). Off unless `rebuild` is in `live`, and every item needs approval. On POSIX hosts, each discovered checkout's Git-ignored `node_modules`, `target`, `.venv`, `venv`, `.pytest_cache`, `.mypy_cache` and `.ruff_cache` folders are candidates when their manifest proves they can be rebuilt (`package.json` plus a lockfile for `node_modules`, `Cargo.toml` for `target`, and a Python manifest or lockfile for the rest) and the folder holds its tool's marker and only that tool's known top-level entries: `CACHEDIR.TAG` or `.rustc_info.json` with Cargo build folders, a package manager state file with package folders, `pyvenv.cfg` with the standard venv layout down to `lib/python*/site-packages`, or `CACHEDIR.TAG` with each file of a pytest, mypy or ruff cache matching that tool's own names. Any other file holds the cache. After the final check the folder is renamed aside, and its identity and contents are compared again before deletion; a mismatch renames it back. A cache is held when it is tracked, a symlink or under one, holds a link that escapes it, changed within `worktree_idle_days`, its checkout's Git HEAD or index changed within that window, or any process or agent session uses the checkout. An approved cache is deleted without an archive copy; the dry run lists its bytes and `triage` totals them.

Without the GitHub CLI (`gh` missing, or `reclaim --no-gh`), pull requests are not checked. Only worktrees and clones on a named branch whose head is an ancestor of the remote's published default branch qualify, proven by local Git ancestry; detached heads are held, and when the remote lists no `HEAD`, both `main` and `master` existing holds everything; closed, squash-merged and abandoned work stays held, and the report says so. Linked worktrees under `.cursor/worktrees`, `conductor/workspaces` and in-repo `.claude/worktrees` count as agent worktrees when they sit under `roots`.

**Archive folders** (`archive` tier). Paths and glob patterns listed under the host's `archive`, once idle long enough. The example's [`wait_period_days = 7`](#cleanup-policy-options) makes every one wait 7 idle days, and the waits set by `archive_idle_days`, entry `days` or `age_days`, and the system-temp minimum have no effect. Without that setting, a folder waits `archive_idle_days` (4 in the example), and system temp folders (`/tmp`, `/var/tmp`, Windows `AppData\Local\Temp` and `Windows\Temp`) need at least 7 idle days. Each is archived, every file's SHA-256 checksum is compared with the original, and only then is the source deleted. An entry may be a table, `{ path = "...", days = 30, backup = "nas", exclude = ["..."] }`: `days` replaces `archive_idle_days` for that pattern (the 7-day temp minimum still applies). `exclude`, and the host's own `exclude` list, drop any match that equals, sits inside or holds an excluded path. `backup` is `nas` (the default) or `none-if-regenerable`, which needs a path ending in `node_modules`, `.venv`, `venv`, `target`, `dist`, `build`, `__pycache__`, `.cache` or `.next`. Both values still archive and verify the copy before deletion. `category` tags the pattern for the report's totals: `scratch` (the default, also for plain string entries), `test-output` or `artifact`. When several patterns match the same path, the first tagged one wins over untagged ones; a pattern that only matches a folder's contents does not tag the folder. An `artifact` path, such as an agent transcript, is held unless the top-level `memory_store` folder (ColdVault first) holds its preservation receipt: `<memory_store>/<sha256 of "HOST:PATH">.json`, with the six Coldvault v2 fields `schema_version`, `host`, `path`, `sha256`, `destination` and `verified_at`. The UTC timestamp uses `YYYY-MM-DDTHH:MM:SSZ`. On the source host, the absolute destination must be an independent regular file outside the cleanup target. Preview checks both files. Removal rechecks the receipt and verifies the current original and destination against the receipt digest. Legacy digest receipts and summary-only receipts hold the original, including under `preservation = "summary"`. Without `memory_store`, artifact paths are never removed. No `archive` or `roots` rule may cover `memory_store`.

The legacy `run` and `github` commands, the `project`, `compact` and `github` tiers and the archive storage cap are removed. A rules file that still sets `hard_pct`, `project_idle_days`, `compact_idle_days`, `compact_weekday`, `nas_cap_gb`, `regenerable_paths`, a host `compact` list or one of those tiers in `live` is rejected with `removed with the legacy run tiers; delete <keys>`, naming each key.

## Idle agent workspaces

Start with `coldcleaner reclaim --agents` on Linux or macOS. This local preview needs Git and no configuration. It skips GitHub, SSH, the archive store and the general home scan. It writes a report and plan under `~/.local/state/coldcleaner/agent-reports`. Without a default rules file, `coldcleaner reclaim` and `coldcleaner reclaim --host local` do the same. A supplied or malformed rules file never silently falls back to discovery. The explicit `--agents` preview cannot apply changes.

For a configured local pass, run `coldcleaner doctor --host local --json` under the account that will run reclaim. Both agent tiers require an accessible archive directory on a [verified mount](#archive-storage). On macOS, check [the two process inventory commands](../README.md#sudo) and allow the scheduler inventory to finish. A worktree whose Git metadata lives under `~/Library` stays protected even when the checkout is elsewhere.

Check `gh auth status` and the account's Git read access to the specific repository separately, including any selected push mirror. Recognized access denials hold the checkout, raise attention and leave the preview incomplete for cleanup. `--no-gh` still checks published Git refs and cannot establish cold-archive eligibility. The offline preview can show build outputs while you diagnose access.

Coldcleaner looks for existing agent checkout directories, skipping symlinked roots. It includes `~/.t3/worktrees`, `~/.codex/worktrees`, `~/.claude/worktrees`, `~/.cursor/worktrees`, `~/.opencode/worktrees`, `~/.local/share/opencode/worktree`, `~/.antigravity/worktrees`, and `worktrees` and `scratch` under `~/.gemini/antigravity`. It also checks `.claude/worktrees` and `.worktrees` inside immediate projects under `~/projects`, `~/REPOS`, `~/src` and `~/code`. Only Git checkouts qualify. Missing process or scheduler access can leave sizes marked `report only`, with no approval IDs or promised savings.

For configured previews, edit the following **top-level** keys in the example rules. `local` must match a POSIX host in the file. The presets supplement its explicit `roots`. Use `--host HOST --local` when the host normally uses SSH. The two tiers below run only on the machine that owns the files.

```toml
agent_worktree_hosts = ["local"]
agent_presets = true
worktree_idle_days = 7
abandoned_idle_days = 30
archive_before_delete = "on"
backup_copy_check = "on"
approval = ["dehydrate", "cold-archive"]
live = []
```

1. **Dehydrate** keeps the checkout, Git metadata, staged changes, source and local commits in place. It can process a dirty checkout without contacting its remote for this check. The folder must be ignored, absent from HEAD and the index, and match a tool layout and project manifest. This covers the build outputs listed under `rebuild` above, Next.js `.next` with build markers, Python `dist` containing only wheels with metadata, and `__pycache__` containing recognized bytecode with matching source. An ambiguous `dist`, arbitrary `build` directory or shared package cache stays put. Dehydration saves every byte in the selected output, including local edits inside installed dependencies, before removing it. It requires at least three idle days even with a shorter wait override.
2. **Cold archive** takes an unfinished, linked agent worktree with a known GitHub origin and no open PR. It waits at least `abandoned_idle_days` (30 by default), three days and any longer wait override. Unavailable PR checks, `--no-gh`, conflicted indexes, intent-to-add entries, submodules or in-progress Git operations keep the checkout. Its archive includes ignored files, untracked files and the exact working files. The adjacent `head.bundle` saves HEAD, unpublished reflog and stash commits, and a tree of the staged index. Restoring those three states reproduces staged and unstaged diffs, including binary edits and staged deletions. The original repository keeps its branch.

Both tiers hold active workspaces, open files, leases, `.keep-local`, Git locks, nested repositories inside the target and escaping symlinks. Dehydrate checks links separately for each output. A virtual environment linked to an external interpreter stays local while a sibling build folder can still qualify. An open file or a `.keep-local` anywhere in the checkout holds all of its outputs. The checks run again before removal. Keep the host idle while reclaim runs. An uncooperative writer can still race the last filesystem check.

For a live policy, configure [verified storage](#archive-storage) and allow the intended checkout roots in [local.json](../README.md#host-local-policy). Enable just the chosen tier in `live`. Run `coldcleaner check-rules` and a **new** `coldcleaner reclaim --host local`, then review the exact paths, bytes and IDs. The offline preview cannot authorize a configured run. Each tier requires explicit item approval even if omitted from `approval`. Bulk triage lists disabled tiers as preview only and skips their IDs. A changed snapshot requires a fresh plan. Disable `rebuild` in `live` before previewing or enabling `dehydrate`. A conflicting policy fails validation.

The action report gives a recovery ID. Keep the `.tar.zst`, receipt, path listing and any `head.bundle` together. `coldcleaner restore ID` rebuilds the output directory or a standalone repository at the original path without needing the old checkout or remote. Use `coldcleaner restore ID --to /absolute/unused/path` to recover elsewhere, and pass the original `--rules` file if it was nondefault. Existing destinations are refused. Additional preserved commits live under `refs/coldcleaner/reflog/`.

## Protections in detail

Reclaim keeps a candidate when any of these is true. An incomplete check also keeps it.

- **Git work not on GitHub.** Dirty files, unpushed commits, open pull requests, and published heads that are neither merged nor the head of a closed pull request. A stash holds the main checkout only; removing a linked worktree preserves the repository's shared stash. Coldcleaner never force-pushes and never creates GitHub repositories.
- **Schedulers.** Paths named by systemd units and timers, crontab, launchd or Task Scheduler. A Task Scheduler action that names a WSL path `/mnt/<drive>/...` protects the matching `<DRIVE>:\...` path. Broad references such as your home folder, `/` or `C:\` protect only that exact path. A system unit link whose target no longer exists is skipped when systemd reports that unit as not loaded (`LoadState=not-found`), and an installed user unit missing from `systemctl --user cat` is skipped only when re-checking `list-unit-files` and `LoadState` (or template instances) confirms it is gone and the remaining batch reads cleanly; any other unreadable scheduler file makes the check incomplete.
- **Running programs.** Files open in a running program, and their parent folders, and the working folders and command lines of running programs. Each live batch takes a fresh snapshot. On Linux and macOS this needs root or passwordless sudo ([README](../README.md#sudo)).
- **Coding agents.** Worktrees, caches and folders in use by T3 Code (a desktop app that runs coding agents), the Codex CLI, Claude Code, Cursor, OpenCode, Antigravity or Windsurf. Coldcleaner reads each agent's local state: T3 Code's `~/.t3/userdata/statev2.sqlite`, Codex's newest `~/.codex/state_N.sqlite`, every `cwd` in Claude Code's `~/.claude/projects/**/*.jsonl`, Cursor's user storage (`workspaceStorage/*/workspace.json`, `globalStorage/storage.json`) and `~/.cursor` session/lock state, OpenCode's `~/.local/share/opencode/opencode.db` and session files, Antigravity's `conversation_summaries.db` (standalone and T3 provider paths) and user storage, and Windsurf's user storage and `~/.codeium/windsurf` session state. It also recognizes in-directory active session locks (`session.lock`, `agent.lock`, `active.lock`, `active-session.json`) inside agent dot-folders (`.cursor`, `.opencode`, `.antigravity`, `.windsurf`, `.t3`, `.claude`, `.codex`). Active runs, open windows, lock files, pinned or unsettled T3 threads, and recently updated agent sessions within the tier's idle days keep their workspaces. An absent agent is noted once per host (`T3 not installed`). If an installed agent's state cannot be read, every candidate on the host is kept with one `IN USE: <agent> state unreadable` reason. Coldcleaner caches each Claude Code session file's `cwd` list in `~/.cache/coldcleaner/claude-sessions.json` and rereads a file whenever its device, inode, size, modification time or change time differs, or it changed in the last 2 seconds; the final check right before removal ignores this cache. Sessions whose folder is the home folder or `/` protect only that folder; sessions on a host `roots` or `shared_roots` entry protect that folder and its ancestors, not what is inside it.
- **`.keep-local`.** Any folder with a `.keep-local` file in it or above it.
- **Linked worktrees.** A checkout stays put when its Git administration or common directory is protected, even if the checkout is elsewhere. On macOS, scheduler references also match paths with different capitalization.
- **Preview activity checks.** Dry runs can read validated Claude session cache entries without updating them. They read live SQLite write-ahead logs and avoid creating sidecars for closed databases. An incomplete or unstable inventory holds candidates.
- **Leases (`coldcleaner lease list` and `.coldcleaner-lease`).** Any user, script or agent can claim a time-bounded lease with `coldcleaner lease acquire PATH --ttl 4h --reason "note"`, extend it with `coldcleaner lease renew PATH --ttl 8h`, inspect active leases with `coldcleaner lease list`, and release it early with `coldcleaner lease release PATH` (stored atomically in `~/.local/state/coldcleaner/leases.json`). You can also write one UTC time such as `2026-12-01T00:00:00Z` to `.coldcleaner-lease` inside a folder. Until expiry or release, the leased path, everything inside it and any candidate containing it are kept from cleanup and `coldcleaner reflink`. Expired leases are ignored automatically; a lease file or registry that is symlinked, unreadable or malformed fails closed and protects candidates. Symlinks, `..` traversal segments, root/home paths and invalid TTL durations are rejected.
- **Artifact markers.** A Cold Stack artifact marker (`.cold-artifact.json` inside a folder, `<file>.cold-artifact.json` beside a file) in, above or inside a candidate keeps it while its `retention.policy` is `keep` or its `temporary` `expires` time is still ahead. A marker that is not a regular file, cannot be read or breaks the schema (`schema_version` 1) also keeps it. An expired `temporary` marker still keeps it while its `owner` is running: a process with a command-line word whose last path part, before its first dot, equals the owner (case-insensitive: for the owner `exampletool`, `exampletool`, `/opt/exampletool.py` and `-m exampletool.run` all count), or a process list that cannot be read (including a Linux `/proc` mounted with `hidepid` when the probe is not root; macOS reads it through `sudo`). Windows protected system processes, whose command lines no one can read, are not checked; they are operating-system processes, not products. On a Windows host the processes of every running WSL distro (WSL 1 or 2) are listed too, as root; if no distro is listed or a list cannot be read, the artifact is kept, so a Windows host without a running distro keeps expired artifacts. This can over-hold: any process whose arguments contain the owner's name, such as an editor or shell in a folder named after it, keeps that owner's expired artifacts for that run. Once a `temporary` marker expires and its owner is not running, the owner has abandoned the artifact, and the tier's own rules apply: a path matched by an `archive` entry with `days = 30` is then archived, verified and deleted once idle 30 days; an unmarked path waits the same 30 idle days.
- **Protected locations.** Rules that overlap one fail to load. On the host, the check refuses any candidate that is inside, equal to or holding one: `/etc`, `/usr`, `/System`, `C:\Windows` (its `Temp` stays allowed), `Program Files*`, the home folder's `Documents`, `Desktop`, `Pictures`, `Library`, `iCloud Drive`/`iCloudDrive`, `Google Drive` and `OneDrive*`, any folder holding `.obsidian`, and the paths in the host's `protected` list (no globs). The host check also covers glob expansions that the rules check cannot see.
  Inside a linked Git worktree under `~/.t3/worktrees` or `~/worktrees`, a `.obsidian` marker
  holds the candidate if Obsidian's vault registry lists the path or the registry cannot be read.
- **Recent changes.** Anything changed within its idle window.
- **File system details.** Mount points and nested file systems. Windows files with alternate data streams. POSIX ACLs, extended attributes, special modes and files owned by other users (the macOS `com.apple.provenance` and `com.apple.quarantine` stamps hold no user data and are the only attributes allowed).
- **Never in scope.** Remote branches, GitHub repositories, registered VM disks, containers, Docker volumes and services other than coldcleaner's own timer. Reclaim never expires archives.

Archive copies keep Windows owner, group and DACL descriptors, and POSIX ownership, modes and timestamps. Checks run again just before removal; they do not lock paths against programs that start writing afterwards.

### Windows and WSL

Use `kind = "powershell"` and explicit `roots` or `archive` entries. An SSH controller can preview ordinary worktrees, clones and listed archives. For local approvals use a [separate native policy](#schedule-windows-local-cleanup). Keep Windows out of `agent_worktree_hosts`. Windows rejects `reclaim --agents` before discovery (text exit 2, JSON `refused` exit 1). Agent presets, Dehydrate and Cold Archive require local POSIX verification. Windows has no verified round trip for their Git index, access controls, alternate streams, reparse points and open or mapped files.

Native Windows reclaim needs every running program's command line. An unreadable command line blocks cleanup. Only the probe itself, kernel processes with PIDs 0 and 4, and processes that Windows reports as protected (for example `lsass.exe`, `Registry`, `LsaIso.exe` and Defender), whose command line and executable path are both unreadable, are left out.

While the WSL virtual machine runs, the Windows check reads the open files of every process inside each running WSL distro, as root and read-only, and maps drive mounts such as `/mnt/c` to Windows paths, so Windows data a WSL job uses stays protected. If that read fails, Windows reclaim is incomplete. The Windows Sandbox template VM counts only while no sandbox session runs. WSL is never stopped.

Running cleanup inside WSL is retired. Runs report its tiers as skipped and keep reporting disk pressure on `C:`. Old WSL archives can still be restored with `restore ID --to-host HOST --to PATH` on a POSIX host.

## Schedule Windows-local cleanup

Use a clone on the Windows machine and an administrator account with Python 3.14, Git and authenticated `gh`. Python supplies Zstandard compression on Windows. The task runs when that account is signed in, including while Windows is locked.

1. Copy the rules to a file outside the clone. Keep only that Windows host, use `kind = "powershell"`, omit `ssh` and give the host its Windows computer name. Keep the host-local cleanup allowlist at `~/.config/coldcleaner/local.json`.
2. Set `nas_root` to a dedicated SMB archive folder accessible to the task account, such as `'\\nas\coldcleaner\archive-windows'`. Give the Windows controller its own archive index and `report_dir`, such as `"~/.local/state/coldcleaner/reports"`. Use separate state from POSIX controllers because their file locks use a different protocol.
3. From the clone, run these commands in elevated PowerShell. Set `$rules` to your rules file and `$python` to the full path of the Python 3.14 executable.

   ```powershell
   & $python -m coldcleaner doctor --rules $rules --host ($env:COMPUTERNAME.ToLowerInvariant()) --local
   & .\windows\install.ps1 -Rules $rules -Python $python -DryRun
   Start-ScheduledTask -TaskName Coldcleaner
   Get-ScheduledTaskInfo -TaskName Coldcleaner
   ```

4. Wait for the task to finish and review the dry-run report. For gated items, run `& $python -m coldcleaner approve --rules $rules PLAN ID` using the plan and item IDs from that report.
5. Run `& .\windows\install.ps1 -Rules $rules -Python $python` to switch the same daily 04:30 UTC task to apply. Keep remote nightly runs off that host after cutover.

A successful dry run with the current rules is required before apply. With archiving enabled, apply requires access to the SMB archive folder.

For Windows worktree cleanup without SMB, set `live = ["worktree"]` and `archive_before_delete = "off"` in the Windows rules before the dry run. Windows holds worktrees with ignored files or unpublished reflog history under these rules. Set `approval = ["worktree"]` to require approval of individual worktrees.

## Archive storage

Archives go under `nas_root` as `<host>/<YYYY-MM-DD>/<name>.tar.zst`, with a `<name>.files.txt` list of every path and an `INDEX.csv` of all archives. The name comes from NAS (network-attached storage). By default the folder must be on an NFS or SMB network share.

A reclaim copy stays marked `attempt.creating`, and listed in `<nas_root>/.attempts/`, until its `INDEX.csv` row is written. The next copy to that `nas_root` deletes any listed, marked folder without a row. It reads only that list, not every archive folder. A retry whose source, permissions and Git head are unchanged reuses the indexed copy after a fresh test-read instead of copying again.

To archive to an external or second internal drive instead, mount it and name its mount point:

```toml
nas_root = "/mnt/backup/coldcleaner"
local_archive_mount = "/mnt/backup"
```

The same verification applies. `local_archive_mount` replaces the network-share check with these: the drive must be mounted at that exact path, the archive folder (after following symlinks) must be on it, it must be a different file system than `/`, it must not be memory-backed (`tmpfs`, `ramfs`), and it must not be the file system of the data being removed.

This mode only supports data on the controller. While it is set, archive candidates and worktrees with ignored data on any other host are left in place with an error in the report, because that host cannot recheck the drive before removal. Use a network share (leave `local_archive_mount` empty) for those hosts. The archive is checked again right before each removal, so an unplugged drive stops the run instead of filling an empty mount folder.

## Run it every night

For a POSIX host without shared storage, set these three keys in its existing `[hosts.<name>]` table:

```toml
report_dir = "~/.local/state/coldcleaner/reports"
archive_before_delete = "off"
live = ["worktree", "clone"]
```

`reclaim --host <name> --local` uses this policy and writes its own reports, plans, and action log. The dry-run guard requires a report from the same local policy. Worktrees and clones with ignored files or unpublished history stay in place. Clone removal still needs approval. Use `approve --report-dir ~/.local/state/coldcleaner/reports PLAN ID` to write it to the local report directory.

From a clean Git clone on branch `main`, run `scripts/deploy.sh local` on Linux or `scripts/install.sh local` on macOS. The packaged systemd timer runs at 04:30 UTC. The macOS LaunchAgent runs at 04:30 UTC while the Mac is awake and the installing user is signed in. It writes errors to `launchd.stderr.log` in the report directory. Both schedulers update their own checkout from `origin/main` before running. Install the host's existing `local.json` allowlist and run `python3 -m coldcleaner reclaim --host <name> --local` to produce the first dry-run report. The scheduler's hostname must match `<name>`.

Add the tiers you want to `live`, for example `live = ["worktree", "archive"]`. Run `coldcleaner reclaim` and review its dry-run report for the current rules before scheduling cleanup. Run the commands below from the shell you used for the quick start. `command -v coldcleaner gh` must print both paths: the scheduled run reuses that shell's `PATH`, the installed `coldcleaner` and your rules file.

On Linux, install a systemd user timer (04:30 local time):

```sh
config="${XDG_CONFIG_HOME:-$HOME/.config}/coldcleaner"
mkdir -p ~/.config/systemd/user
cat > ~/.config/systemd/user/coldcleaner.service <<EOF
[Unit]
Description=coldcleaner nightly reclaim

[Service]
Type=oneshot
Environment="PATH=$PATH"
ExecStart="$(command -v coldcleaner)" reclaim --apply --rules "$config/rules.toml"
SuccessExitStatus=3
Nice=10
IOSchedulingClass=idle
EOF
cat > ~/.config/systemd/user/coldcleaner.timer <<EOF
[Unit]
Description=Nightly coldcleaner run

[Timer]
OnCalendar=*-*-* 04:30:00
Persistent=true

[Install]
WantedBy=timers.target
EOF
systemctl --user daemon-reload
systemctl --user enable --now coldcleaner.timer
loginctl enable-linger "$USER"
```

`loginctl enable-linger` lets the timer run while you are logged out. Check it with `systemctl --user list-timers coldcleaner.timer` and read a run with `journalctl --user -u coldcleaner.service`. `SuccessExitStatus=3` treats "worked, but a disk is still at or above `alert_pct`" as success, so `journalctl` shows a `coldcleaner: ATTENTION:` line instead of a failed unit. Add `OnFailure=<your-alert>.service` under `[Unit]` to be told about failures. To stop the nightly run: `systemctl --user disable --now coldcleaner.timer`.

For an installed CLI without a Git checkout, macOS and other hosts without systemd can use cron (04:30 local time):

```sh
config="${XDG_CONFIG_HOME:-$HOME/.config}/coldcleaner"
( crontab -l 2>/dev/null; echo "30 4 * * * PATH='$PATH' '$(command -v coldcleaner)' reclaim --apply --rules '$config/rules.toml'" ) | crontab -
```

## Commands

Every command accepts `--rules PATH`. `reclaim`, `status`, `doctor`, `metrics`, `triage`, `report-diff` and `approve PLAN ID` also accept `--report-dir PATH`; reports otherwise go to `report_dir` from the rules (`~/.local/state/coldcleaner/reports` in the example).

- `coldcleaner check-rules` validates the rules file without contacting hosts or scanning disks. Add `--json` for a versioned validation result. It exits 0 when the rules are valid, 1 when they are invalid (for example `missing required key alert_pct`) and 2 for usage or runtime errors, including an unreadable rules file.
- `coldcleaner doctor` prints one PASS or FAIL line per check: Python 3.14+, `zstd`, `git`, `gh auth status`, a writable `nas_root` and `report_dir` (or their nearest existing parent), and for each `reclaim_hosts` host (or `--host`) that it answers over SSH and that its process check, including passwordless sudo, its scheduler inventory and, on POSIX hosts, its `lsof` scan work. Add `--json` for structured check results. It writes, moves and deletes nothing. It exits 0 when every check passes, 1 when a check fails, and 2 for usage or runtime errors. Invalid rules exit 1 with `--json` and 2 in text mode.
  - With `archive_before_delete` on, any `live` tier needs an existing `nas_root`. `worktree`, `clone`, `archive` and enabled agent tiers also need it on [verified storage](#archive-storage). `rebuild` never archives, but a Windows controller needs the SMB share for any `live` tier because `reclaim --apply` checks it first. With `local_archive_mount` set, `nas_root` fails when a selected host uses SSH and `worktree`, `clone` or `archive` is live, because reclaim refuses to archive that host's data. With `live = []` and no agent tier, a folder that can be created passes.
  - On Linux the scheduler inventory needs `crontab` and the user's systemd manager. If it cannot connect to the user bus, run Coldcleaner from a login session. For a service account, an administrator can run `loginctl enable-linger USER`; then set `XDG_RUNTIME_DIR=/run/user/UID` for the run.
  - `doctor` does not check for an external `tar` command. You need it to restore a legacy archive without a `.sha256.json` receipt.
- `coldcleaner reclaim` previews or, with `--apply`, performs cleanup ([What reclaim removes](#what-reclaim-removes)). `--host` picks one host. `--json` prints one JSON summary ([Calling it from another tool](#calling-it-from-another-tool)). `--no-cache` bypasses the SQLite archive scan cache and reads archive indexes and receipts directly from disk. When `--apply` finds a current dry run for only some hosts, it applies those and dry-runs the rest; the summary then holds the dry run under `preview`.
- `coldcleaner status` shows disk use per host and the last report without changing files. A host at or above `alert_pct` gets a note on its line. Add `--local` with `--host` to inspect a configured local host without SSH, and `--json` for versioned JSON output (`0` ok, `1` attention or refused, `2` incomplete or error).
- `coldcleaner mcp` runs a read-only Model Context Protocol (MCP) server over stdio using JSON-RPC 2.0. The rules path is bound at startup from `--rules`. Tools include `cleaner_status`, `cleaner_top`, `cleaner_find_archives`, `cleaner_verify_archives`, `cleaner_report_diff`, `cleaner_metrics`, `cleaner_leases`, `cleaner_doctor`, and `cleaner_check_rules`.
  - `cleaner_doctor` takes an optional `host` and `local` and returns `schema_version`, `ok`, `status` (`ok` or `attention`) and the same `checks` as `doctor --json`. An unknown host returns JSON-RPC error `-32602`.
  - `cleaner_check_rules` takes no arguments and returns `schema_version`, `ok`, `status`, `live`, `alert_pct` and the configured `hosts` names. If the rules file can no longer be read or is invalid, the result has `isError: true`. Tool errors replace host paths with `<path>`.
  - `cleaner_verify_archives` accepts optional `host`, `deep`, `limit` (1–500, default 50), and `no_cache`. It returns the same versioned result as `verify-archives --json`. The issue list can be shortened to fit the MCP response budget. `total_issues` still counts every finding.
  - `cleaner_report_diff` accepts `base` and `target` together (relative paths inside the bound report directory), or `latest`. With none of them it compares the latest two plans. Optional `category`, `min_growth_bytes` and `limit` (1–500, default 50) work as in `report-diff`. Invalid arguments, unsafe paths, missing files and a report directory that is missing, lacks the needed permissions or is reached through a symlink return `-32602`. Invalid report contents return `isError: true`. The whole response, including its request ID and `Content-Length` header, stays within 256 KiB. If it would be larger, the item lists are shortened, `truncated` is true, and the totals still cover every matching item. If that is still too large, only the integer totals and `truncated` are returned. If the request ID leaves no room for those, the call returns `-32600` with a null ID.
  - Messages can be newline-delimited JSON or `Content-Length` frames, and each reply uses the framing of its request. Each request can be up to 256 KiB, and each frame's headers up to 8 KiB. A frame that is malformed or too large returns `-32600`, and one that isn't valid JSON returns `-32700`. After either error, the server skips ahead to the next valid `Content-Length` header, even if it starts mid-line.
- `coldcleaner find TERM` searches archive records and file lists. It prints one line per archive with its restore ID, then matching members. Add `--json` for structured output with `scan_cache` telemetry, or `--no-cache` to bypass the SQLite archive scan cache.
- `coldcleaner report-diff [BASE TARGET]` compares two saved dry runs from a POSIX controller. It reads only those files and, when no files are named, the rules file and report directory. It doesn't scan, write, start subprocesses or use the network. Files can be two `.plan.json` plans or two saved `reclaim --json` dry-run summaries with status `ok` or `attention`, but not one of each. Without files, or with `--latest`, it compares the latest two plans in `report_dir` or `--report-dir`.
  - Items match by host, tier, category and path. Repeated entries for the same item are added together and show the lowest ID. An item whose category changed appears as removed and added. `added` and `removed` list items found in only one file. `grown` lists items that got larger, limited to growth of at least `--min-growth-bytes N`. `--category NAME` limits the whole comparison: plans use `worktree`, `clone`, `archive` and `rebuild`, while summaries use the report categories plus `archive` for uncategorized archive rows. `--limit N` (default 50) limits each list, not the totals.
  - Plans contain only items that were proposed for cleanup. An item can appear or disappear because of cleanup, a policy or host-selection change, or an unreachable host. Compare runs that cover the same hosts and rules.
  - Absolute paths, unusual names and values that look like secrets appear as `<redacted>`. Use an item's `id` to look it up in the plan. Summary rows without an ID have a null `id`. Simple relative labels stay visible. Each file can be up to 16 MiB. Report files must be readable. On Linux, folders in their paths need only search permission, but comparing the latest plans also needs read permission on the report directory. Without `O_PATH` (such as on macOS), every folder must be readable. Report files, the report directory and every folder in their paths must not be symlinks. The only exception is a root-owned folder link directly under `/`, such as `/tmp` on macOS. Its target can't pass through another symlink.
  - Exit codes are `0` for a completed comparison, `1` when `--fail-on-growth [BYTES]` is set and `delta_bytes` (the net change in reclaimable bytes) is more than `BYTES` (default 0), and `2` for invalid arguments, rules or files. With `--json`, exit 1 has status `attention`. Put `--fail-on-growth` after the two files when you omit `BYTES`.
- `coldcleaner verify-archives` checks the archive index, bundles, and staging entries from a POSIX controller. It reads `nas_root` directly without writing to the store, reports, cache, or scratch space. Use `--rules` to select a rules file, `--host` to filter by archived host name, and `--limit N` to check at most N bundles in path order. Store-level findings still appear with a limit. The command always bypasses the cache and accepts `--no-cache` explicitly.
  - The verifier checks tar structure and file lists and flags unsafe paths, missing files, and incomplete staging entries. A symbolic link must match its receipt and resolve within the archive root, including through other links. Use `--deep` to check recorded SHA-256 digests. Legacy archives with file lists alone receive structural checks. Run when writers are idle to avoid reporting in-progress copies as incomplete.
  - Exit codes are `0` for a clean check, `1` for integrity findings, and `2` for invalid arguments, invalid rules, or a missing or unreadable store root. With `--json`, `checked` and `total_archives` show scan coverage, and `hashed_archives` counts healthy bundles verified with SHA-256. The result reports `corrupt`, `incomplete`, and `unsafe_entries` counts. Each issue has `code`, `archive` (store-relative), `host`, and `detail`. At most 500 issues are listed. `truncated` indicates omitted issues.
- `coldcleaner restore ID` puts an archive back where it came from. `--member M` restores one path from it, and `--to PATH` restores somewhere else. Restore refuses to overwrite an existing path and does not need `--apply`. After cleanup, the report row for each item saved in a verified archive gives this command with its ID. Unchecked archives give no command. Items moved to local quarantine still show their own restore command. Files restored from an archive keep their original modified times, so a later cleanup can archive them again if your rules cover the path. To keep a restored folder, put an empty `.keep-local` file in it. Hold a single file with `coldcleaner lease --host HOST acquire PATH --ttl 7d`, which lasts until the lease expires.
- `coldcleaner restore-drill` restores one random archive into a temporary folder under `~/.cache/coldcleaner/restore-drill` on this machine, checks every path against `.files.txt` and every file against the archive's SHA-256 receipt, deletes the copy and appends pass or fail to `restore-drill.jsonl` in the report folder. It does not change the archive or `INDEX.csv`, and exits 1 on a failure. Add `--no-cache` to bypass the SQLite archive scan cache. `scripts/install.sh` schedules it weekly.
- `coldcleaner approve PLAN ID...` (or `approve PLAN all`) approves items from a dry-run plan ([Approval mode](#approval-mode)). It refuses IDs that are not in the plan and records nothing then.
- `coldcleaner triage` summarizes worktrees held in the latest scans by reason (with the action that releases them), by repo and by age, then lists the oldest ten. Age is days since the action log first recorded the path. `--host` limits it to one host. `--archive-older-than DAYS` lists abandoned worktrees from the newest dry-run plans under the current rules that have been held at least DAYS. It is a dry run unless you add `--apply`, which approves them like `approve PLAN ID`; the next `reclaim --apply` rechecks each one, copies its whole tree and `head.bundle` to the NAS, verifies the copy and removes it.
- `coldcleaner triage --interactive` steps through candidates from the latest complete dry-run plan per host. It shows the size, scan reason, archive requirements and protection checks. Add `--apply` to save individual approvals, a directory's `.keep-local` marker, or a lease with a duration you enter. A blank response skips the item. Quit or EOF ends the review. Use `--dry-run` for a text preview or `--json` for a versioned JSON preview. Both previews work with piped input.
- Use `--approved-only` on the reclaim dry run, triage and reclaim apply to require approval for every candidate, including worktrees and artifacts that normally have optional approval. An apply in this mode processes matching approvals for live tiers and leaves retained quarantine entries alone. Earlier approvals for unchanged items can still be used. Store a review in a separate `--report-dir` if it needs a separate approval registry.
- `reclaim --push-remote NAME` selects a named GitHub remote such as `upstream`, `fork` or `mirror` for Git durability proof. The default uses the existing GitHub `origin` proof. Named alternates must use `github.com` over HTTPS or SSH on the standard port. Coldcleaner queries GitHub over HTTPS and compares each direct `refs/remotes/NAME/BRANCH` object ID with the live branch. A commit qualifies if it matches or is an ancestor of a verified branch tip. Default-branch ancestry requires a verified tip matching the live server's HEAD. Coldcleaner rejects local paths, IP addresses, other hosts, rewritten URLs and ambiguous URLs. It checks pull requests on the selected repository and on `origin` when both point to GitHub. Pass the same flag to triage and apply to use the matching dry-run plan.
- `coldcleaner reflink` deduplicates identical clean files (tracked files and build/dependency trees) across active Git worktrees sharing a repository inside the scanned `roots` on the same filesystem. On Linux Btrfs/XFS/bcachefs/OCFS2 (`linux-fideduperange`, `apply_supported: true`), `--apply` uses the kernel-atomic in-place `FIDEDUPERANGE` ioctl, which compares bytes under inode locks (aborting on concurrent writes) and preserves the existing inode, ACLs, extended attributes, ownership and hardlinks. On macOS APFS (`apfs-no-atomic-inplace`, `apply_supported: false`), dry-run scans and reports duplicate bytes across worktrees, while `--apply` strictly refuses to overwrite existing files in-place and returns a clean `unsupported` no-op with exit 0 and zero modifications, because APFS lacks kernel-atomic in-place `FIDEDUPERANGE` and replacing live files via `clonefile` plus `os.replace` can race concurrent writes or inherit destination-directory ACLs. Pass optional local root or repository `paths`, or omit them to scan `roots` from the rules file (`--host` and `--local` select one host, respecting the host's `protected` list). Dry-run is the default; pass `--min-bytes BYTES` to adjust the minimum file size (default 4096) and `--json` for structured output. Non-CoW filesystems (such as ext4, tmpfs or NTFS) return a clean `unsupported` no-op with exit 0 and no modifications. It never acts on worktrees outside configured `roots`, built-in or configured `protected` locations (including resolved symlink targets, loaded from `--rules` even when positional `paths` are passed), `.keep-local` folders, active or malformed `.coldcleaner-lease` markers, `.git` files or directories, nested repositories, symlinks, special files, files with active open write handles (best-effort), uncommitted or dirty files, files across different devices, or files already sharing an inode or physical extents. Every candidate is verified byte-for-byte (size and SHA-256) against its canonical donor first.
- `coldcleaner worktree PATH` plans a new Git worktree and copy-on-write clones of heavy ignored folders from the source checkout. Dry-run is the default (`--dry-run` says so explicitly); `--apply` creates it. Use `--repo DIR` for the source (default: current folder), `--branch NAME` for a new branch (default: detached HEAD) and `--base REF` for the commit (default: `HEAD`). The default folder names are `node_modules`, `.venv`, `venv`, `target`, `.next`, `.nuxt`, `.svelte-kit`, `.turbo`, `.mypy_cache`, `.pytest_cache` and `.ruff_cache`; repeat `--include NAME` to replace that list. It clones only folders Git ignores and lists as entirely untracked, whose parent exists at the base commit. It never clones Git metadata, nested repositories, symlinks, protected or leased folders, agent session folders with active markers, special files, files owned by someone else, or files it finds open for writing. It only reads the source, so an agent session in the source checkout does not block it. Because symlinks are skipped, run your package manager afterward to restore `node_modules/.bin` and virtual environment interpreters; cloned virtual environments still name the source path. Source and destination must be on the same device and use Linux `FICLONE` or APFS `clonefile`. `--apply` first test-clones one file and creates no worktree if that fails. There is no full-copy fallback. Each folder is cloned in a temporary sibling and renamed into place. If one fails, its temporary folder is removed, the worktree stays and the result is `incomplete`. `git worktree add` runs your checkout hooks and filters as usual.
- `coldcleaner lease acquire PATH --ttl 4h --reason "note"`, `coldcleaner lease renew PATH --ttl 8h`, `coldcleaner lease list` and `coldcleaner lease release PATH` manage time-bounded cleanup leases stored atomically in `~/.local/state/coldcleaner/leases.json` (no rules file required locally; pass `--host HOST` to manage leases on a configured host, and `--json` for versioned JSON output).
- `coldcleaner metrics` prints one row per host for the last 7 days (`--days N` to change): bytes acted on, the `df` drop across `reclaim --apply` runs, distinct candidates, acted and held-for-a-person paths, the automation rate (acted ÷ (acted + held)), paths seen again after removal, restored archives (all time), the latest restore drill result from `restore-drill.jsonl` in the report folder, the disk-used trend and the age of the oldest held worktree. It reads the action log, the reports, `held.json` and `INDEX.csv` and changes nothing. Add `--json` for structured output with `scan_cache` telemetry, or `--no-cache` to bypass the SQLite archive scan cache. Every `reclaim` report repeats the table under `## Metrics`, after the host sections.
- **Human actions (7d)** counts successful `approve PLAN ID`, `restore ID` and `find TERM` commands by the machine that ran them. Each command records its timestamp, host, command and item count in `storage-time.jsonl` under the report directory. A search with no matches still counts as one action. The column follows the time window selected by `--days`.
- Every `reclaim` run (dry run or apply) also rewrites `fleet/summary.md` in the report folder: per host, the after-run disk % from up to 30 retained `reclaim --apply` reports (sparkline, latest, min, max), bytes reclaimed in the displayed action window, worktrees held now by reason with the 5 largest, and the policy (`live`, idle days, `roots` and `archive` counts, archive entries with their own `days`). A separate managed-bytes table shows the latest apply observation, a 30-day trend when the retained observations support it, and counts of complete, partial, and unavailable reports in the last 30 days. This includes valid collected apply reports. Older reports without managed measurements contribute only to the unavailable count. If the logs cannot be read, the file says why; if it cannot be written, the run prints a warning and its exit code is unchanged.

### Restore to another path

If something already exists at the restore path, `coldcleaner restore ID` leaves it unchanged, exits 2 and tells you to use `--to PATH`. Choose a path that does not exist yet:

```sh
coldcleaner restore ID --to /tmp/recovered
```

This refusal alone says nothing about the archive's condition. If the archive reader failed for another reason, the message adds `The archive reader also failed` with the error. On a Windows controller, that line can also appear just because the refusal ended the read early. From a POSIX controller, `coldcleaner verify-archives --deep` checks stored archives.

`--to PATH` replaces the archived root, also with `--member`. For an archive rooted at `.scratch`, `--to /tmp/recovered --member .scratch/evidence.txt` writes `/tmp/recovered/evidence.txt`. `/tmp/recovered` must not already exist.

## Reports

Read each host's highlights first. Configured dry runs check candidate paths against the host's [local allowlist](../README.md#host-local-policy) in one batch. The three largest categories by proposed bytes exclude outside-policy and unverified rows. Both groups retain their counts and bytes separately. A match grants no approval. Storage, per-run limits, live tiers and safety checks still apply. The offline `--agents` preview ranks potential savings without an allowlist check.

The three most common hold groups appear next to the total skipped count. JSON hosts with actions include `overview` with `top_categories`, `holds`, `outside_local_policy`, `local_policy_unknown` and `inventory_bytes`. `would_free_bytes` and the overall category table still describe the whole projection before policy filtering. Inventory rows are report only. The Markdown detail shows the 20 most common exact skip reasons, groups the remainder and lists the largest skips. The latest snapshot retains every row in `fleet/waiting.json`.

`Held as a precaution` means an installed agent's session state could not be read, for example a `~/.codex` folder with no `state_*.sqlite` database. Coldcleaner cannot tell what that agent is using, so it keeps every candidate, and zero savings does not mean there is nothing to clean. Any of those items may still be in use. Without this line, a hold such as `Codex thread uses <path>` comes from a completed check. The full error is in the report and in the host's JSON `notes`. Resolve it and preview again. The native CLI prints the same warning without a count. The warning does not change the exit code.

Each run writes a timestamped Markdown report in the report folder. For each host it shows disk use before and after, and every proposed or applied action with its size. Skipped items are summed by reason, with counts and bytes, and the 20 largest are listed by path. Skip sizing shares up to 120 seconds per tier across batches and respects the host deadline. It uses up to four workers and reports lower bounds when a path is unreadable or measurement runs out of time. Sizes reflect allocated bytes where available. Skips never count toward savings. In proposals and completed actions, [hard-linked files](#hard-linked-files) count only when removing the path releases their blocks. Skips show allocated bytes. A `reclaim` report also lists, per host, the 20 largest folders directly under home or a `roots` entry that no `archive` rule or worktree covers, with a hint such as "looks like scratch", "benchmark output" or "agent transcripts". That report-only scan stops after 30 seconds or at the host deadline, whichever comes first. Coldcleaner never acts on what it lists. `reclaim --apply` keeps each folder's last size in `~/.cache/coldcleaner/unlisted.json` on that host; a folder not measured in time shows that size with its date, and a "Grew since the last scan" table lists folders that got bigger. Dry runs read the cache but never write it. In `--json`, each host carries them as `unlisted` with `unlisted_complete` and `grew`. A `reclaim` report opens with "Totals by category": items, reclaimable bytes (proposed plus done) and acted bytes for completed worktrees, scratch and temp, test and benchmark outputs, and archived agent artifacts. `--json` carries the same numbers as top-level `categories`, including `worktree`, `scratch`, `test-output` and `artifact`, with `dehydrate` and `cold-archive` for those tiers. The report lists both alternatives when a checkout and one of its build directories qualify. The host and category totals count the outer path once.

An optional top-level `attention_note` path names a Markdown file, such as a team notes channel. After each `reclaim --apply`, including a dry run started to obtain apply coverage, coldcleaner appends an `ATTENTION` line for hosts that remain unreachable over SSH after retry or have disk use at or above `alert_pct`. Apply also reports at least 1 GiB skipped due to the deletion limit and newly held worktrees. The line names the report. The held set is kept in `held.json` in the report folder; a host whose run had errors keeps its previous set, and a run that started before the last saved one leaves it unchanged. If the note cannot be written, the run exits 1. Without `attention_note`, nothing is written.

An optional top-level `manual_notes` array of one-line strings in the rules adds a final "Manual fixes, report only" section.

Dry runs still inspect the hosts over SSH. Long scans write progress to stderr every five seconds, with folder and file counts, bytes and elapsed time.

Worktree removal and preview rows also record `head`, `branch`, `remote`, `merged` (whether the head is an ancestor of the remote's published default branch, `HEAD`, or else the only one of `main` and `master`, proved by the probe or, when that commit is not fetched locally, by GitHub's compare API; false also covers unavailable proof), and `pull_requests` (PR URLs matching that exact head). To recreate a removed worktree, use a local checkout of the logged `remote` and run `git -C <repo> worktree add <path> <head>`. When the row has a branch that no longer exists locally, run `git -C <repo> worktree add -b <branch> <path> <head>` instead. If the branch was retained or is in use, restore the exact commit with `git -C <repo> worktree add --detach <path> <head>`.

Every reclaim row also names the policy it ran under: `rule` (`<host>.<key>:<value>`, the `roots` entry, or `archive` pattern that selected the path), `idle_days` (the idle window applied, or null when the row stopped before one was chosen or none applies), `rules_sha256` (SHA-256 of the rules file bytes) and `code` (the full Git commit of the controller checkout, or the installed package label).

`reclaim --apply` also appends one JSON line per action to `reclaim-actions.jsonl` in the report folder. When a new line would push that file past `actions_log_mb` (default 10), it is gzipped to `reclaim-actions-<UTC timestamp>.jsonl.gz`, read back and only then removed. Rotated files are kept; read them with `zcat`.

Each host acts on at most `max_items_per_run` items (default 200) and `max_gib_per_run` GiB (default 100) per `reclaim --apply`. A host table can override either limit. Within each Git tier, reclaim tries the largest estimated checkouts first. A worktree or clone that exceeds the remaining byte budget is skipped with `deletion limit reached`, and smaller checkouts can still fit. Hitting the item limit or exceeding the byte budget in the archive tier also skips the rest on that host. If the limit skips total at least 1 GiB, the run exits 3 with an `ATTENTION:` line unless it failed.

After reclaim writes a report, it keeps the newest 30 reports and newest 30 dry-run plans
in that report folder. It also keeps the newest plan for the current rules, the newest
complete dry-run report covering each host under those rules, and the plans paired with
those reports. Plans referenced by approvals, the fleet snapshot, or active or rotated
action logs stay available outside the 30-plan limit. Retention applies only to top-level
reclaim report and plan history. Recovery archives and action logs are kept.
Disk trends, disk space freed, and managed-artifact observations use retained reports.
Frequent scans can leave fewer days of disk history than the requested metrics window.

A host table can set `managed_bytes_target` to a positive integer in bytes. The fleet summary scores the latest apply observation against that target when coverage is complete. The 30-day trend requires retained complete observations with the same rules hash at least 30 days apart. Counts cover the last 30 days, and the comparison can use an older baseline.

### Hard-linked files

Each report's `Sizes:` line separates two measures. Proposals, completed removals and their totals show releasable space. Skipped, held, quarantined and report-only items, and managed bytes, show allocated space. Neither is the logical file size that `ls -l` prints, so a sparse file counts only its allocated blocks. Windows is the exception. Both measures there use logical file sizes rounded up to 512 bytes, so a sparse or compressed file can show more than it occupies.

The size of a proposal is what removing that path alone releases. A file with several hard links counts once, and only if all of its names are inside the path. The two names Cargo gives a binary under `target/debug` count once. Files that pnpm or uv linked from a package store outside the path count as zero, because the store keeps their blocks. Category totals, `would_free_bytes` and completed actions use the same sizes. Rows sized this way also carry `allocated_bytes`, the full allocation of every file name in the path.

When files with names outside the path keep space in use, the report adds "Space kept by links outside a proposal" below the proposed actions. For each affected proposal it shows the bytes and files kept and up to five of the largest files, each with the number of names it has outside the path. File paths start at the proposed folder's name. In `--json` the same details are in the proposal's `linked_outside` object, with integers `files` and `bytes` and a `largest` array of `path`, `bytes` and `other_names`. Proposals with nothing kept this way omit it, as do skips, completed actions and `would purge` rows. Any remaining difference between `allocated_bytes` and `bytes` is names of the same file repeated inside the path.

The link counts come from the scan that sizes the proposal. Coldcleaner does not search the disk for the other names, which can be in another proposal. To list them on a Linux host with GNU findutils and coreutils, set `FILE` to the listed file's full path (the proposed path's parent folder, then the path shown in the report) and run this in a shell there:

```sh
FILE='/full/path/to/listed/file'
find "$(stat -c %m -- "$FILE")" -xdev -samefile "$FILE" -print
```

This is the system file search, not `coldcleaner find TERM`, which searches archives. It only prints paths, including the names inside the proposal. It walks the whole filesystem, so it can take a while. Names in folders your account cannot read, or outside a bind mount, are missing from the list.

- A file linked between two proposals counts in neither, so a total can be lower than the space recovered.
- Skips show allocated bytes, not freeable bytes. An item held before inspection counts each linked file once. An item held after inspection counts every file name, as `max_gib_per_run` does.
- A `deletion limit reached` row shows the bytes checked against the limit. The 1 GiB alert adds up these rows, so it can fire when a cleanup would release less. `coldcleaner top` ranks skipped items and pending purges by the same sizes.
- `managed_artifacts.bytes` and `managed_bytes_target` measure what is still on disk, so proposals, skips and quarantined items all count at their allocated size. If a run removes something inside a folder that it held before inspection, only the released bytes are subtracted. The estimate can stay high until the next scan.
- A `would quarantine` row shows what the later purge would release. Moving an item to quarantine releases nothing, so a `quarantine` row shows its allocated size, as `held in quarantine` does in later scans. Neither counts in `would_free_bytes` or `acted_bytes`.
- `coldcleaner triage` shows held worktrees at their allocated size. Its approval list shows what removal would release.
- A `would purge` row shows the allocation recorded at quarantine. Links can change after that, so `would_free_bytes` and the category totals leave it out. The purge reports what it released.
- Shared extents from reflinks or snapshots are not detected.
- `max_gib_per_run` ignores this adjustment. It still counts the full allocation of every file name.

### Approval mode

Every `reclaim` dry run writes `<report>.plan.json` next to its report, listing each candidate with a stable `id`, host, tier, path, bytes, rule and reason. The ID is a hash of the host, tier, path, Git head (worktrees) and every file's path, type, size, modification time and change time, so it stays the same while the item is unchanged. `coldcleaner approve PLAN ID...` records approvals in `approvals.json` in the report folder.

Items of a tier listed in the top-level `approval` array, or matched by an archive table entry with `approval = true`, are acted on by `reclaim --apply` only when their current ID is approved. Others are skipped with `APPROVAL NEEDED`; an approved item whose ID has changed since the plan is skipped with `APPROVAL STALE`. Each approved item still passes every fresh check before acting, and its ID is recomputed from the fresh check and again by the host right before removal, so a change after approval also skips it. An approval is used up once the item is acted on. On a native Windows controller, approve from the local plan using the same rules file and report folder as the nightly task. The ID uses NTFS change time and file identity. Filesystems where the probe cannot prove change time are held. Windows hosts reached over SSH still hold gated items with `APPROVAL UNAVAILABLE`. Tiers and entries without the flag act automatically, as before.

## Ranked disk usage

Run `coldcleaner top` to rank reclaimable worktrees and archive candidates from the latest recorded
reclaim snapshot. The default view omits WSL and hosts configured for report collection.
Run `coldcleaner reclaim --host HOST` first to get a fresh dry-run
snapshot. `top` reads that snapshot and prints the scan time. Use `--host HOST` to narrow the view.
For a local nightly with its own policy and report directory, use the same `--host HOST --local`
and, when applicable, the same `--report-dir` as the dry run. From source, use
`python3 -B -m coldcleaner top` to suppress Python's bytecode cache.

The ranking uses the byte estimates and safety decisions from the scan. Items deferred by the
deletion limit or waiting for approval also appear, with approval needs marked. A counted directory
includes its contents once, including any nested virtual environment or `node_modules`.
Standalone managed dependency directories get their own rows. Repo labels use recognizable
checkout names, with recorded GitHub origins as a fallback. Tool labels use directory names.
Unattributed labels read `unknown`.

`coldcleaner top --json` prints one object:

| Field | Type | Meaning |
| --- | --- | --- |
| `schema_version` | integer | `1` |
| `status` | string | `ok`, `partial`, or `incomplete` |
| `scanned` | object of strings | Host names mapped to scan timestamps in ISO 8601 |
| `missing_hosts` | array of strings | Selected hosts without a usable snapshot under the current rules |
| `partial_hosts` | object of string arrays | Present when coverage is partial. Maps host names to available scan diagnostics |
| `items` | array of objects | Largest first. Each item has string `host`, `path`, `repo`, `tool`, and `category`, integer `bytes`, and boolean `approval` |
| `totals` | object | `repo`, `tool`, and `category` each map labels to integer byte totals |

A usable snapshot with no candidates gives an empty `items` array. Exit 0 means all selected
snapshots were usable. Exit 1 returns a versioned `refused` object with a `reason` string for invalid
options or rules. Exit 2 means at least one host lacks a usable scan under the current rules.
Partial scans still rank the available items, and the text view puts coverage warnings above the ranking.
Snapshots without recorded coverage require a fresh scan. If the snapshot data cannot be read, the
versioned `incomplete` object contains a `reason` string.

## Calling it from another tool

`doctor --json`, `status --json`, and `check-rules --json` each print one object with integer `schema_version` (currently 1) and string `status`.

- `doctor` returns `ok` on exit 0 or `attention` on exit 1. The `checks` array contains a string `name`, boolean `ok` and string `detail` for each check.
- `status --json` returns `ok` on exit 0, `attention` on exit 1 (disk at or above `alert_pct` or partial host outage), `refused` on exit 1 for invalid rules, and `incomplete` on exit 2 (all hosts unavailable, unreadable or corrupt last report, invalid arguments, or runtime error). Fields include `code`, `alert_pct`, `report_dir`, `report_count`, `hosts` (per-host disk totals, percentages, `available`, `at_or_above_alert`, `attention`, and `error`), `last_report` (metadata and action/skip counts, or `null`), `attention`, and `errors`.
- `check-rules` returns `ok` on exit 0, with a `live` array of tier names and integer `alert_pct`.
- `reflink --json` returns `ok` or `unsupported` on exit 0, `incomplete` on exit 1/2 when an error occurs, and `refused` on exit 1 for invalid rules. Fields include `mode` (`dry-run` or `apply`), `backend` (`linux-fideduperange`, `apfs-no-atomic-inplace`, or `unsupported`), `apply_supported` (boolean), `min_bytes`, `worktree_groups`, `worktrees_scanned`, `candidate_files`, `relinked_files`, `reclaimable_bytes`, `reclaimed_bytes`, `skipped` (reason counts), `candidates` (`donor`, `target`, `bytes`, `sha256`, `action`), `notes`, and `errors`.
- `worktree --json` returns `ok` on exit 0; `unsupported`, `refused` or `incomplete` on exit 1; and `incomplete` on exit 2 for invalid arguments or runtime errors. Plan and apply results include `mode`, `backend` (`linux-ficlone`, `apfs-clonefile`, or `unsupported`), `apply_supported`, `repo`, `worktree`, `branch` (or `null`), `base` (commit SHA), `created`, `directories` (`path`, `files`, `bytes`, `action`), `cloned_files`, `cloned_bytes`, `estimated_saved_bytes` (logical file bytes compared with a full copy), `skipped`, `notes`, and `errors`. Refusals and exit 2 results contain a string `reason` instead. In text mode, refusals exit 2.
- `find --json TERM` and `metrics --json` return `schema_version` (1), `status` (`ok`), command data (`term` and `records` for `find TERM`, `days` and `hosts` for `metrics`), and `scan_cache` (`status`, `hits`, `misses`, `pruned`, and optional `fallback_reason`).
- Both `doctor` and `check-rules` return `refused` on exit 1 for invalid rules and `incomplete` on exit 2 for usage or runtime errors. These objects contain a string `reason`.

`coldcleaner reclaim --rules /path/to/rules.toml --host local --json` is the stable entry point for other programs. With a pip install, or from the repository folder, `python3 -m coldcleaner reclaim --rules /path/to/rules.toml --host local --json` does the same. One JSON object goes to stdout and progress to stderr. Add `--apply` to act.

| JSON exit | `status` | Meaning |
| ---: | --- | --- |
| 0 | `ok` | The run completed without findings that need attention. |
| 1 | `attention` | Partial SSH outage, disk pressure, deletion limits, denied GitHub access, partial managed coverage or missing apply coverage. |
| 1 | `refused` | Reclaim refused to start because the rules are invalid or an apply prerequisite was unmet. |
| 2 | `incomplete` | Arguments were invalid, a file could not be read or written, a step failed, or no host completed after an SSH outage. |

Schema version 1 always includes integer `schema_version` and string `status`. A refusal, invalid arguments or a rules read error includes a string `reason`. Run summaries have these fields.

| Field | Type and meaning |
| --- | --- |
| `mode` | `dry-run` or `apply`. An apply request with no covered hosts produces a `dry-run` with status `attention`, or `incomplete` if it fails. |
| `code` | String describing the running revision, or `null` if unavailable. |
| `report`, `plan` | Path strings, or `null` when the corresponding file was not written. Apply never writes a plan. |
| `errors` | Array of error strings that belong to no single host. |
| `categories` | Object keyed by `worktree`, `clone`, `scratch`, `test-output`, and `artifact`. Each entry has integer `items`, `reclaimable_bytes`, and `acted_bytes`. |
| `hosts` | Array of host objects. |
| `preview` | Present when apply also dry-runs uncovered hosts. This is a second run summary with the same schema version. The outer status and exit code cover both runs. |
| `scan_cache` | Present when archive metadata was cached, bypassed (`--no-cache`), unsupported (Windows), or fell back to direct reads. Contains `status` (`ok`, `bypassed`, `fallback`, or `unsupported`), integers `hits`, `misses`, `pruned`, and optional `fallback_reason`. |

### Archive scan cache

Coldcleaner caches parsed archive metadata (`INDEX.csv`, `*.files.txt`, `*.sha256.json`, `head.bundle` metadata, and preservation receipts) in `~/.cache/coldcleaner/archive-scan-cache.sqlite3` using WAL mode and atomic transactions. Every entry is keyed strictly on exact `lstat()` identity stamps `(path, st_dev, st_ino, st_size, st_mtime_ns, st_ctime_ns)` plus schema and code version tags, and deleted archives are pruned automatically. On Windows, persistent caching is disabled (`status: "unsupported"`) because `st_ctime_ns` is creation time rather than inode change time. The cache is never stored inside user workspaces or archive roots, rejects symlinked cache paths or sidecars, and falls back to direct uncached reads if SQLite is read-only, corrupt, or unavailable. Pre-removal verification reads and live mutable workspace `idle_days` / `lstat()` walks are **never** bypassed by this cache. Pass `--no-cache` to bypass the cache on `reclaim`, `find TERM`, `metrics`, or `restore-drill`.

Each host has string `name` and `attention` (empty when clear), boolean `unreachable`, and number-or-null `disk_before_percent` and `disk_after_percent`. Integers `would_free_bytes` and `acted_bytes` tally proposed and completed actions. The integer `skipped` counts skipped rows, whose reasons appear in the Markdown report. The `errors` and `notes` arrays contain strings. The `actions` array lists non-skip rows with string `tier`, `action`, `path` and `reason`, integer `bytes`, and tier-specific fields. Proposals and completed removals also have an integer [`allocated_bytes`](#hard-linked-files). Proposals can have a [`linked_outside`](#hard-linked-files) object.

See [Reports](#reports) for the per-host `overview`. Checked proposals carry `local_policy` (`matched`, `outside` or `unknown`). Unreadable discovery paths and incomplete skip sizing leave managed coverage partial. Run a new preview after resolving them. A partial preview cannot serve as the required dry run for cleanup.

The report-only folder scan has a boolean `unlisted_complete`. Each `unlisted` row has strings `path` and `hint`, an integer `bytes`, a boolean `complete`, and a `measured` timestamp string when the size came from the cache. Each `grew` row has a string `path`, integer `bytes` and `before`, and the previous measurement's timestamp string `since`.

Each host's `managed_artifacts` object has integer-or-null `bytes` and a `coverage` of `complete`, `partial` or `unavailable`. The estimate is the [allocated size](#hard-linked-files) of observed worktrees, clones, and listed archive paths remaining after the scan. Unavailable measurements have null bytes. Overall disk percentages describe the whole filesystem. Nested build output in an independently eligible abandoned worktree is included in the worktree's measured bytes and follows the worktree's approval and verified archive.

## Limitations

- Projects with nested repositories need manual review.
- Tests use temporary folders, local Git remotes and fake hosts. They do not prove correctness on every remote system, so review every live configuration before use.

## Cleanup policy options

Set these in the existing rules file. The three switches accept `"on"` and `"off"`; omitted switches behave as `"on"`.

- `quarantine_days` is a positive integer, default **7**. A later archive-tier apply purges an expired local quarantine after checking the item and its protections again, including when NAS archiving has since been enabled. A change to the item or its host’s archive policy holds it for restore. Only a purge counts toward reclaimed bytes.
- `archive_before_delete = "off"` moves eligible non-Git items into a private sibling directory on the same filesystem. The action log and report include the quarantine path and the `coldcleaner restore quarantine:<host>:<id>` command. Restore returns the entire item to its original path, or to an unused path on the same filesystem with `--to`. The parent directory must exist. On a host that uses local reclaim, use `coldcleaner restore --local quarantine:<host>:<id>`. Standalone reclaim holds the restored item for a fresh recovery interval. A failed move holds the item. With archiving off, standalone rules may omit `nas_root`. Unpublished reflog history and Windows worktrees with ignored files remain held without a recovery archive. Archive-tier candidates containing Git repositories are held when copies are off; use the clone or worktree tier for Git retirement. Nested repositories, including bare repositories, hold candidates in every tier when copies are off.
- `backup_copy_check = "off"` skips archive read-back for fresh and reused copies. Source-change, archive-presence and drive-identity checks remain enforced.
- `notes_vault = "off"` skips artifact receipts quietly, even when the vault path or app is missing. With this setting absent or `"on"`, missing vaults and receipts still hold artifacts, exactly as before.
- `wait_period_days` is one idle wait in days that replaces `worktree_idle_days`, the 1-day wait for merged worktrees, `archive_idle_days`, entry `days` and `age_days`, and the 7-day system-temp minimum. The replacement can be shorter: with the example's `wait_period_days = 7`, an entry with `days = 30` is eligible after 7 idle days. `0` disables the wait. Delete the line to use the separate windows. Abandoned worktrees still wait `abandoned_idle_days`, and [agent worktrees](#idle-agent-workspaces) at least 3 days. In structured action rows where an idle wait applies, `idle_days` shows that wait. Rows for items already in quarantine show their quarantine retention instead.

Protected paths, active processes, Git publication proof, approvals and deletion limits remain enforced.

`fleet/summary.html` renders the same summary as a static page, with no server or JavaScript. Its waiting list shows up to five largest holds and five approval requests per host, with the next action for each. A current eligible dry-run item includes a shell-quoted approval command. Approval cannot override safety holds. The weekly storage line totals reclaim run minutes, including manual runs and dry runs and item approvals recorded in `storage-time.jsonl` since installation. Both summary files are replaced under the existing fleet lock.
The waiting list uses `fleet/waiting.json`, replaced per host from every current report action, including unsized skips; a newer host snapshot replaces previous approval previews. After an apply run, an approval hold asks for a fresh dry run.
