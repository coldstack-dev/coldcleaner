# Local Rust CLI

Use `coldcleaner-rs` to preview one machine without installing Python. The executable includes the scanner, rule parser, SQLite reader, tar verifier, gzip and Zstandard readers. It never starts the Python controller. A local preview can still need Git, GitHub CLI and the operating system's process and scheduler tools.

## Build and copy

1. On a build machine with Rust and Cargo 1.93 or newer, a C compiler and the target platform's linker, run these commands from the checkout root.

   ```sh
   cargo test --locked --manifest-path rust/Cargo.toml
   cargo build --release --locked --manifest-path rust/Cargo.toml
   ```

2. Copy `rust/target/release/coldcleaner-rs` to the destination's executable search path. Windows uses `coldcleaner-rs.exe`. Build for the destination CPU, operating system and ABI. A cross build with `--target TRIPLE` puts the executable under `rust/target/TRIPLE/release/`. A Linux musl target allows a static executable. Neither Cargo nor a Python environment needs to travel with the executable.

3. Review [the example rules](../rules.example.toml). Start with `live = []`. For Windows, set the local host's `kind` to `"powershell"`, use Windows paths, and leave agent tiers disabled. Pass an explicit rules file to avoid selecting a checkout's policy. Installed copies look under `$XDG_CONFIG_HOME/coldcleaner` or `~/.config/coldcleaner`.

   ```sh
   coldcleaner-rs check-rules --rules rules.example.toml --json
   coldcleaner-rs doctor --rules rules.example.toml --host local --json
   coldcleaner-rs status --rules rules.example.toml --host local --json
   coldcleaner-rs reclaim --rules rules.example.toml --host local --no-gh --json
   ```

A source export without a local Cargo registry needs the locked crates at build time. On an offline builder, prepare a Cargo source replacement or populate the Cargo cache from the lockfile before disconnecting. The binary needs no registry.

See [Rust dependency sources](../rust/UPSTREAM.md) for the locked versions and license records.

## What the commands do

| Command | Scope |
| --- | --- |
| `check-rules` | Validates the configuration without probing hosts. |
| `doctor` | Reports the running native version, local tools, process and scheduler inventories and the storage the live tiers need. The Zstandard reader is built in, and the process inventory covers open files without a separate `lsof` scan, so the open files row fails when that inventory fails. |
| `status` | Reads local disk usage and summarizes the latest recognized report. |
| `reclaim` | Writes a dry-run report and a proposal plan. It never removes, moves, archives or approves workspace files. |
| `reclaim --agents` | Discovers local POSIX agent worktrees and proposes eligible build outputs without a rules file or network checks. |
| `verify-archives --deep` | Reads a POSIX archive store, checks its index, manifests, safe member names, link targets, recovery bundles and recorded file hashes. It never extracts payloads. |
| `reflink ROOT` | Compares clean files at matching paths in related worktrees. Returns candidates with hashes and byte counts. |

Use `--host NAME --local` on the named machine to use its local policy. The existing Python controller handles SSH, collection, approvals, applying cleanup, quarantine, archive creation and restore. The standalone CLI refuses `reclaim --apply`, so only the Python controller can report `deletion limit reached`. For a configured Dehydrate or Cold Archive preview, follow [idle agent workspaces](reference.md#idle-agent-workspaces). A plan identifies what would be preserved. Keep the originals until an approved controller has written and verified the archive.

The Python controller can accept IDs from the native JSON plan for explicit approval. Generating the plan grants no approval. The native Markdown report omits the completion marker required by the controller's [dry-run check](reference.md). Run a fresh controller preview before any cleanup. The controller checks the current rules, candidate identity and applicable holds again.

### Linux process inventory

On Linux, the native process inventory reads `/proc`. A non-root process looks for a root-owned copy of this same executable at `/usr/local/libexec/coldcleaner-proc-scan-rs` and invokes only `sudo -n -- /usr/local/libexec/coldcleaner-proc-scan-rs _proc-scan-v1`. The path and all its parents must be root-owned and cannot be writable by group or others. The [Python helper and its sudo rule](../README.md#sudo) do not cover this executable. An administrator can separately review and authorize that exact argument list, replacing `alice` with the user:

```text
alice ALL=(root) NOPASSWD: /usr/local/libexec/coldcleaner-proc-scan-rs _proc-scan-v1
```

Never grant unrestricted privileged access to the CLI. Process inventory reveals local process paths. The executable installs no helper, policy, service or timer. Without sufficient access, affected candidates stay held. Check `doctor` and the report's skip reasons before interpreting zero savings.

### Other system tools

Linux scheduler checks use `crontab`, `systemctl --user` and unit files. macOS uses `lsof`, `ps`, `crontab` and launchd property lists. Windows uses PowerShell process and scheduled-task inventory and checks NTFS stream and file access. Git inspection uses the system Git. GitHub checks require authorized read access. `--no-gh` suppresses pull request queries. Git publication checks can still use `git ls-remote`.

Only the separate `reflink` command implements native apply. It requires an explicit `--apply` and a supported Linux filesystem. Review the preview before requesting it. On Btrfs or reflink-capable XFS, the engine clones the donor into an unnamed file with `FICLONE`. Under the shared lease lock it rechecks identities, writers, clean Git paths and active sessions. The kernel compares each range with `FIDEDUPERANGE` before sharing identical data in place. No named destination is replaced. APFS is preview-only. Unsupported filesystems report `unsupported`. Reflink counts refer to matching file bytes, not a guarantee about physical blocks after compression or other references.

Names for the same inode count as `already_shared`. If either file in an otherwise eligible pair has another hard link, both engines skip the pair as `hardlinked`. The Linux operation checks again before each range.

If a later range fails, the candidate is marked `partially reflinked`. Both
`reclaimed_bytes` and the per-file count include only the bytes the kernel
confirmed. Check `skipped` and `errors` for the reason sharing stopped.

## Python controller

The Python CLI automatically uses an executable named `coldcleaner-rs` on an absolute search path for local POSIX previews. Set `COLDCLEANER_RS` to an absolute path to choose a particular build. The controller keeps the session, process, scheduler and policy checks. It never delegates remote or mutating commands.

Linux process inventory preserves non-UTF-8 path bytes from command arguments and environment variables. After a controller upgrade, administrators should refresh the [Python inventory helper](../README.md#sudo). A stale helper leaves affected candidates on hold.

| `COLDCLEANER_ENGINE` | Behavior |
| --- | --- |
| `auto` (default) | Use the native scanner when available. Fall back to Python if the scanner is missing or fails. Reserve half the scan timeout for that fallback. A shorter scan deadline lets Rust return partial sizes before the subprocess timeout. |
| `python` | Always use the original Python scanner. |
| `rust` | Require a working scanner. Missing executables and malformed responses fail the check. A failed scan includes up to 512 bytes of diagnostic output. Entries requiring controller-specific checks still go through the Python guard. |

Replace the executable when you update the controller. The controller rejects tree results without the `freeable` byte count or the `linked_outside` details. Automatic mode then scans with Python, and `rust` mode reports `invalid tree metadata`.

In automatic mode a timeout disables the scanner for the rest of the probe. Local protection checks share one deadline between the scanner and the Python guard. If that scanner fails, the controller uses Python for the remaining batches in the preview.

Both CLIs emit schema version 1 with `--json`. The standard JSON commands exit 0 for success, 1 for attention or refusal and 2 for incomplete execution or invalid arguments. Text reclaim uses 3 for attention. Reflink returns 0 for a successful preview or unsupported filesystem and 1 for reported scan errors. Read the status and per-host fields before interpreting the totals.
