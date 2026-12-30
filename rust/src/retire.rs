use crate::{
    Args,
    git::{self, Discovery, Result, git, optional, raw, valid_oid},
    origin::{self, Published, Pull},
    platform::*,
    reclaim::{Safety, exclusions, skip},
    report::{self, Preview},
    rules::{self, Config},
    scan::{self, Options},
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

const DIRTY: &str = "IN USE: uncommitted work or stashes";
const OWNER: &str = "IN USE: repository owns other registered worktrees";
const UNPUBLISHED: &str = "UNIQUE: unpushed commits or incomplete origin proof";
const OPEN: &str = "IN USE: open pull request";
const UNMERGED: &str = "IN USE: work is neither merged nor closed at this head";

struct Checkout<'a> {
    path: &'a Path,
    admin: PathBuf,
    common: PathBuf,
    head: String,
    branch: String,
    index: Option<String>,
    staged: bool,
    dirty: bool,
    ignored: bool,
    stash: bool,
    shared_stash: bool,
    owns_other: bool,
    remote: String,
}

impl<'a> Checkout<'a> {
    fn inspect(path: &'a Path, seen: &mut BTreeSet<PathBuf>) -> Result<Self> {
        unlinked(path)?;
        unlinked(&path.join(".git"))?;
        if git(path, &["rev-parse", "--show-toplevel"])? != path_text(path) {
            return Err("not a repository root".into());
        }
        let (admin, common) = git::git_dirs(path)?;
        git::check_locks(&admin, &common, seen)?;
        if git::active(&admin) {
            return Err("Git worktree locked or operation in progress".into());
        }
        let local = git(
            path,
            &[
                "for-each-ref",
                "--format=%(refname)",
                "refs/worktree/",
                "refs/bisect/",
                "refs/rewritten/",
            ],
        )?;
        if !local.is_empty() {
            return Err(format!(
                "per-worktree refs require preservation: {}",
                local.replace('\n', ", ")
            ));
        }
        let head = optional(path, &["rev-parse", "--verify", "-q", "HEAD"])?;
        let target = optional(path, &["symbolic-ref", "-q", "HEAD"])?;
        let branch = if target.is_empty() {
            String::new()
        } else {
            target
                .strip_prefix("refs/heads/")
                .ok_or("non-branch symbolic HEAD requires manual preservation")?
                .into()
        };
        let dirty = !raw(
            path,
            &["status", "--porcelain=v1", "--untracked-files=normal"],
        )?
        .is_empty();
        let entries = raw(path, &["ls-files", "--stage", "-z"])?;
        let flags = raw(path, &["ls-files", "-v", "-z"])?;
        let unsupported = entries.split(|b| *b == 0).any(|s| {
            s.starts_with(b"160000 ")
                || s.split(|&b| b == b'\t')
                    .next()
                    .is_some_and(|attr| matches!(attr.last(), Some(b'1' | b'2' | b'3')))
        }) || flags.split(|b| *b == 0).any(|s| {
            s.first()
                .is_some_and(|b| *b == b'S' || b.is_ascii_lowercase())
        });
        let changed = git::output(path, &["diff", "--cached", "--quiet", "--no-ext-diff"])?
            .status
            .code();
        let mut index = if unsupported || !matches!(changed, Some(0 | 1)) {
            None
        } else {
            Some(sha256(&entries))
        };
        let ignored = !raw(
            path,
            &[
                "ls-files",
                "--others",
                "--ignored",
                "--exclude-standard",
                "--directory",
                "--no-empty-directory",
            ],
        )?
        .is_empty();
        let grafts = common.join("info/grafts");
        if exists(&grafts) && !grafts.metadata().is_ok_and(|m| m.len() == 0) {
            return Err("Git grafts prevent ancestry proof".into());
        }
        let worktree = path.join(".git").is_file() && admin != common;
        if worktree
            && git::agent_path(path)
            && (exists(&admin.join("config.worktree"))
                || !raw(path, &["ls-files", "--resolve-undo"])?.is_empty()
                || raw(
                    path,
                    &[
                        "diff",
                        "--cached",
                        "--name-only",
                        "--no-renames",
                        "-z",
                        "--ita-visible-in-index",
                    ],
                )? != raw(
                    path,
                    &[
                        "diff",
                        "--cached",
                        "--name-only",
                        "--no-renames",
                        "-z",
                        "--ita-invisible-in-index",
                    ],
                )?)
        {
            index = None;
        }
        let shared_stash = !git(path, &["stash", "list", "--format=%H"])?.is_empty();
        let owns_other = !worktree && git::listing(path)?.iter().any(|p| p != path);
        let remote = optional(path, &["remote", "get-url", "origin"])?;
        Ok(Self {
            path,
            admin,
            common,
            head,
            branch,
            index,
            staged: changed != Some(0),
            dirty: dirty || unsupported,
            ignored,
            stash: !worktree && shared_stash,
            shared_stash,
            owns_other,
            remote,
        })
    }

    fn agent_idle(&self, days: f64) -> Result<()> {
        if self.admin.parent() != Some(self.common.join("worktrees").as_path()) {
            return Err("agent cleanup needs a registered linked worktree".into());
        }
        let event = git(
            self.path,
            &[
                "reflog",
                "show",
                "-1",
                "--date=unix",
                "--format=%gD",
                "HEAD",
            ],
        )?;
        if !event.is_empty() {
            let latest = event
                .strip_prefix("HEAD@{")
                .and_then(|v| v.strip_suffix('}'))
                .and_then(|s| s.parse::<u64>().ok())
                .ok_or("unreadable Git activity timestamp")?;
            if latest as f64 > now() - days * 86400.0 {
                return Err(format!("recent Git activity within {days} days"));
            }
        }
        git::idle(&self.admin, days).map_err(|_| format!("recent Git activity within {days} days"))
    }

    fn published(&self, listing: &Published) -> Result<(bool, bool)> {
        if !valid_oid(&self.head) {
            return Ok((false, false));
        }
        let main = listing.main.as_ref();
        let merged = main.is_some_and(|sha| {
            sha == &self.head
                || git::output(self.path, &["merge-base", "--is-ancestor", &self.head, sha])
                    .is_ok_and(|out| out.status.success())
        });
        if merged || listing.refs.contains(&self.head) {
            return Ok((true, merged));
        }
        let refs = git(
            self.path,
            &[
                "for-each-ref",
                "--format=%(objectname)",
                "--contains",
                &self.head,
            ],
        )?;
        Ok((refs.lines().any(|sha| listing.refs.contains(sha)), false))
    }

    fn unpublished(
        &self,
        oids: &BTreeSet<String>,
        refs: &BTreeSet<String>,
    ) -> Result<BTreeSet<String>> {
        let candidates = oids.difference(refs).cloned().collect::<BTreeSet<_>>();
        if candidates.is_empty() {
            return Ok(candidates);
        }
        let local = git(self.path, &["for-each-ref", "--format=%(objectname)"])?;
        let known = local
            .lines()
            .filter(|s| refs.contains(*s))
            .collect::<Vec<_>>();
        if known.is_empty() {
            return Ok(candidates);
        }
        if !candidates.iter().all(|s| valid_oid(s)) {
            return Err("invalid Git history".into());
        }
        let mut args = vec!["rev-list"];
        args.extend(candidates.iter().map(String::as_str));
        args.push("--not");
        args.extend(known);
        args.push("--");
        let missing = git(self.path, &args)?;
        Ok(missing
            .lines()
            .filter(|s| candidates.contains(*s))
            .map(str::to_owned)
            .collect())
    }

    fn history(&self, clone: bool, listing: &Published) -> Result<usize> {
        let mut logs = vec!["HEAD".to_string()];
        if clone {
            let mut commits: BTreeMap<String, Vec<String>> = BTreeMap::new();
            let mut unique = Vec::new();
            for line in git(
                self.path,
                &[
                    "for-each-ref",
                    "--format=%(objectname) %(objecttype) %(refname)",
                ],
            )?
            .lines()
            {
                let fields = line.split_whitespace().collect::<Vec<_>>();
                let [oid, kind, name] = fields.as_slice() else {
                    return Err("invalid Git reference".into());
                };
                if name.starts_with("refs/heads/") {
                    logs.push(name.to_string());
                }
                if *name == "refs/stash" || listing.refs.contains(*oid) {
                    continue;
                }
                if *kind != "commit" {
                    unique.push(name.to_string());
                } else {
                    commits
                        .entry(oid.to_string())
                        .or_default()
                        .push(name.to_string());
                }
            }
            let missing = self.unpublished(&commits.keys().cloned().collect(), &listing.refs)?;
            for name in missing {
                unique.extend_from_slice(&commits[&name]);
            }
            if !unique.is_empty() {
                unique.sort();
                unique.truncate(5);
                return Err(format!(
                    "UNIQUE: local refs not on GitHub origin: {}",
                    unique.join(", ")
                ));
            }
        } else if !self.branch.is_empty() {
            logs.push(format!("refs/heads/{}", self.branch));
        }
        let mut history = BTreeSet::new();
        for log in logs {
            history.extend(
                git(self.path, &["reflog", "show", "--format=%H", &log, "--"])?
                    .lines()
                    .map(str::to_owned),
            );
        }
        if !clone {
            history.remove(&self.head);
        }
        Ok(self.unpublished(&history, &listing.refs)?.len())
    }
}

#[derive(Default)]
struct Remote {
    listings: BTreeMap<String, Result<Published>>,
    nogh: bool,
    missing: bool,
}

struct Proof {
    merged: bool,
    published: bool,
    pulls: Vec<Pull>,
    repo: String,
}

impl Remote {
    fn proof(&mut self, item: &Checkout) -> Result<Proof> {
        let repo = origin::repository(&item.remote)?;
        let listing = self
            .listings
            .entry(repo.clone())
            .or_insert_with(|| Published::lookup(&repo))
            .as_ref()
            .map_err(Clone::clone)?;
        let (published, mut merged) = item.published(listing)?;
        let pulls = if self.nogh {
            Vec::new()
        } else {
            match origin::pulls(&repo, &item.branch, &item.head) {
                Ok(rows) => rows,
                Err(e) if e == origin::UNAVAILABLE => {
                    self.nogh = true;
                    self.missing = true;
                    Vec::new()
                }
                Err(e) => return Err(e),
            }
        };
        if self.nogh && item.branch.is_empty() {
            merged = false;
        }
        if published
            && !merged
            && !self.nogh
            && let Some(main) = &listing.main
        {
            merged = origin::merged(&repo, &item.head, main);
        }
        Ok(Proof {
            merged,
            published,
            pulls,
            repo,
        })
    }
}
impl Proof {
    fn hold(&self, item: &Checkout) -> Option<&'static str> {
        if item.dirty || item.stash {
            return Some(DIRTY);
        }
        if self.pulls.iter().any(|r| r.state == "OPEN") {
            return Some(OPEN);
        }
        if !self.published {
            return Some(UNPUBLISHED);
        }
        if self.merged
            || self
                .pulls
                .iter()
                .any(|r| r.head == item.head && matches!(r.state.as_str(), "CLOSED" | "MERGED"))
        {
            return None;
        }
        if self
            .pulls
            .iter()
            .any(|r| r.state == "MERGED" && origin::merged(&self.repo, &item.head, &r.head))
        {
            return None;
        }
        Some(UNMERGED)
    }
}

fn copy_policy(cfg: &Value, clone: bool) -> &'static str {
    if cfg["archive_before_delete"] == "off" {
        "archive disabled by rules"
    } else if cfg["backup_copy_check"] == "off" {
        "archive enabled; copy check disabled"
    } else if clone {
        "the clone requires a verified NAS copy"
    } else {
        "ignored data require a verified NAS copy"
    }
}

struct Planner<'a> {
    cfg: &'a Config,
    safe: &'a Safety,
    discovery: &'a Discovery,
    name: &'a str,
    approved_only: bool,
    excludes: Vec<PathBuf>,
    remote: Remote,
}

impl Planner<'_> {
    fn worktree(&mut self, item: &Checkout) -> Result<Value> {
        let cfg = &self.cfg.data;
        let path = item.path;
        let agent = rules::has(&cfg["agent_worktree_hosts"], self.name)
            && item.common != item.admin
            && git::agent_path(path)
            && cfg["archive_before_delete"] != "off"
            && cfg["backup_copy_check"] != "off";
        let cold = agent && self.cfg.agent(self.name, "cold-archive");
        let wait = cfg["wait_period_days"].as_f64().unwrap_or(0.0);
        let abandoned = cfg["abandoned_idle_days"].as_f64().unwrap();
        let age = if agent {
            3.0_f64.max(wait).max(if cold { abandoned } else { 0.0 })
        } else {
            abandoned
        };
        let guard = |days: f64| -> Result<Value> {
            if agent {
                if self.excludes.iter().any(|e| overlap(e, path)) {
                    return Err("excluded by rules".into());
                }
                item.agent_idle(days)?;
            }
            self.safe.inspect(
                path,
                days,
                Options {
                    agent,
                    checkout: true,
                    ..Default::default()
                },
            )
        };
        if item.stash || item.dirty && guard(age).is_err() {
            return Err(DIRTY.into());
        }
        let proof = self
            .remote
            .proof(item)
            .map_err(|e| if item.dirty { DIRTY.into() } else { e })?;
        let held = proof.hold(item);
        let display = format!("https://github.com/{}", proof.repo);
        let rule = format!("{}.roots:{}", self.name, self.discovery.sources[path]);
        let (tier, action, info, days, reason, identity, approval) = if let Some(kind) = held {
            let reason = if kind == UNPUBLISHED {
                format!(
                    "{kind}: head {} is not on {display}",
                    item.head.chars().take(12).collect::<String>()
                )
            } else {
                kind.to_owned()
            };
            let supported = if cold {
                item.index.is_some() && !item.head.is_empty()
            } else {
                !item.staged && item.index.is_some()
            };
            if self.remote.nogh
                || !supported
                || (!agent && item.shared_stash)
                || proof.pulls.iter().any(|p| p.state == "OPEN")
            {
                return Err(reason);
            }
            let info = guard(age).map_err(|_| reason.clone())?;
            let tier = if cold { "cold-archive" } else { "worktree" };
            if let Some(row) = self
                .safe
                .check_schedule(path, tier, &rule, &json!(age))
                .map_err(|_| reason.clone())?
            {
                return Ok(row);
            }
            let identity = if cold {
                format!(
                    "[{}, {}, {}, {}, {}]",
                    quoted(&item.head),
                    quoted(&item.branch),
                    quoted(&item.remote),
                    quoted(item.index.as_deref().unwrap()),
                    quoted(&self.cfg.sha)
                )
            } else {
                quoted(&format!("abandoned {}", item.head))
            };
            let contents = if cold {
                "whole tree including ignored files, staged index"
            } else if agent {
                "source"
            } else {
                "whole tree"
            };
            let why = format!(
                "ABANDONED: {reason}; idle {age} days; approval required; {contents} and Git history go to a verified NAS copy"
            );
            (
                tier,
                "would archive abandoned worktree",
                info,
                age,
                why,
                identity,
                true,
            )
        } else {
            let default = cfg["worktree_idle_days"].as_f64().unwrap();
            let days = if agent {
                wait.max(3.0)
            } else {
                cfg["wait_period_days"].as_f64().unwrap_or(if proof.merged {
                    default.min(1.0)
                } else {
                    default
                })
            };
            if agent && (item.staged || item.index.is_none()) {
                return Err("IN USE: active Git work".into());
            }
            let listing = self.remote.listings[&proof.repo].as_ref().unwrap();
            let unique = item.history(false, listing)? != 0;
            if cfg["archive_before_delete"] == "off" {
                if unique {
                    return Err("unpublished reflog history requires archive_before_delete".into());
                }
                if item.ignored && (cfg!(windows) || cfg["nas_root"].is_null()) {
                    return Err("ignored files require archive_before_delete".into());
                }
            }
            let info = guard(days)?;
            if let Some(row) = self
                .safe
                .check_schedule(path, "worktree", &rule, &json!(days))?
            {
                return Ok(row);
            }
            let why = if item.ignored || unique {
                format!(
                    "DURABLE ELSEWHERE: current head is published and merged/closed; {}{}",
                    if unique {
                        "unique reflog history and "
                    } else {
                        ""
                    },
                    copy_policy(cfg, false)
                )
            } else {
                "DURABLE ELSEWHERE: clean published head is merged/closed".into()
            };
            (
                "worktree",
                "would remove worktree",
                info,
                days,
                why,
                quoted(&item.head),
                self.approved_only || rules::has(&cfg["approval"], "worktree"),
            )
        };
        let urls = proof
            .pulls
            .iter()
            .filter(|r| r.head == item.head)
            .map(|r| &r.url)
            .collect::<Vec<_>>();
        Ok(report::with_links(
            json!({"tier":tier,"action":action,"path":path_text(path),"bytes":info["freeable"],"allocated_bytes":info["bytes"],"reason":reason,"head":item.head,
            "branch":item.branch,"remote":display,"merged":proof.merged,"rule":rule,
            "idle_days":days,"id":report::item_id(self.name,tier,path,&identity,&info),"approval":approval,"pull_requests":urls}),
            &info,
        ))
    }

    fn clone_row(&mut self, item: &Checkout, keeper: bool) -> Result<Value> {
        let cfg = &self.cfg.data;
        if item.dirty || item.stash {
            return Err(DIRTY.into());
        }
        if item.ignored && cfg["nas_root"].is_null() {
            return Err("ignored files require archive_before_delete".into());
        }
        if item.owns_other {
            return Err(OWNER.into());
        }
        let name = origin::repository(&item.remote)?.to_lowercase();
        if !keeper {
            return Err(format!("KEEP: only checkout of {name} on this host"));
        }
        let proof = self.remote.proof(item)?;
        if let Some(why) = proof.hold(item) {
            return Err(why.into());
        }
        let listing = self.remote.listings[&proof.repo].as_ref().unwrap();
        let unique = item.history(true, listing)?;
        if unique != 0 {
            return Err(format!(
                "UNIQUE: {unique} reflog commits not on GitHub origin"
            ));
        }
        let days = cfg
            .get("wait_period_days")
            .unwrap_or(&cfg["worktree_idle_days"]);
        let info = self.safe.inspect(
            item.path,
            days.as_f64().unwrap(),
            Options {
                checkout: true,
                ..Default::default()
            },
        )?;
        let rule = format!("{}.roots:{}", self.name, self.discovery.sources[item.path]);
        if let Some(row) = self.safe.check_schedule(item.path, "clone", &rule, days)? {
            return Ok(row);
        }
        Ok(report::with_links(
            json!({"tier":"clone","action":"would remove clone","path":path_text(item.path),"bytes":info["freeable"],"allocated_bytes":info["bytes"],
            "reason":format!("DURABLE ELSEWHERE: every local ref, HEAD and reflog is on GitHub; another checkout remains; {}",copy_policy(cfg,true)),
            "head":item.head,"branch":item.branch,"remote":format!("https://github.com/{}",proof.repo),"rule":rule,
            "idle_days":days,"id":report::item_id(self.name,"clone",item.path,&quoted(&item.head),&info),"approval":true}),
            &info,
        ))
    }
}

fn record(
    p: &mut Preview,
    tier: &str,
    path: &Path,
    result: Result<Value>,
    cfg: &Config,
    discovery: &Discovery,
) {
    let row = match result {
        Ok(row) => row,
        Err(e)
            if e.starts_with("Git origin lookup failed")
                || e.starts_with("GitHub PR inventory") =>
        {
            let reason = e.clone();
            p.errors.push(e);
            json!({"tier":tier,"action":"error","path":path_text(path),"reason":reason,"bytes":0,
                "rule":format!("{}.roots:{}",p.name,discovery.sources[path]),"idle_days":if tier=="clone"{cfg.data["worktree_idle_days"].clone()}else{Value::Null}})
        }
        Err(e) => skip(tier, path, e),
    };
    p.rows.push(row);
}

pub fn plan(
    cfg: &Config,
    a: &Args,
    p: &mut Preview,
    safe: &Safety,
    discovery: &Discovery,
    seen: &mut BTreeSet<PathBuf>,
) -> Result<()> {
    let name = p.name.clone();
    let host = &cfg.data["hosts"][&name];
    let mut planner = Planner {
        cfg,
        safe,
        discovery,
        name: &name,
        approved_only: a.approved_only,
        excludes: exclusions(rules::strings(&host["exclude"]))?,
        remote: Remote {
            nogh: a.no_gh,
            ..Default::default()
        },
    };
    let min = cfg.data["abandoned_idle_days"]
        .as_f64()
        .unwrap()
        .min(3.0)
        .min(
            cfg.data["wait_period_days"]
                .as_f64()
                .unwrap_or_else(|| cfg.data["worktree_idle_days"].as_f64().unwrap().min(1.0)),
        );
    let mut busy = Vec::new();
    for path in &discovery.worktrees {
        let check = if git::agent_path(path) && rules::has(&cfg.data["agent_worktree_hosts"], &name)
        {
            min.max(3.0)
        } else {
            min
        };
        if safe.running.is_ok()
            && safe.sessions.blocked.is_empty()
            && let Err(e) = safe.busy(path, check)
        {
            let why = if raw(
                path,
                &["status", "--porcelain=v1", "--untracked-files=normal"],
            )
            .is_ok_and(|s| !s.is_empty())
            {
                DIRTY
            } else {
                "IN USE: active workspace"
            };
            busy.push(skip("worktree", path, format!("{why}; {e}")));
            continue;
        }
        let result = Checkout::inspect(path, seen).and_then(|item| planner.worktree(&item));
        record(p, "worktree", path, result, cfg, discovery);
    }
    p.rows.extend(busy);
    let mut checkouts = Vec::new();
    let mut deferred: Vec<(&Path, Result<Value>)> = Vec::new();
    let mut names: BTreeMap<String, BTreeSet<PathBuf>> = BTreeMap::new();
    for path in &discovery.clones {
        let candidate = Checkout::inspect(path, seen).and_then(|item| {
            let key = origin::repository(&item.remote)?.to_ascii_lowercase();
            names.entry(key.clone()).or_default().insert(path.clone());
            Ok((key, item))
        });
        match candidate {
            Ok((key, item)) => checkouts.push((key, item)),
            Err(e) => deferred.push((path, Err(e))),
        }
    }
    checkouts.sort_by_key(|(_, item)| std::cmp::Reverse((item.path.as_os_str().len(), item.path)));
    let mut candidates = Vec::new();
    let deadline = Instant::now() + Duration::from_secs(30);
    for (key, item) in checkouts {
        if item.dirty || item.stash || item.owns_other || names[&key].len() == 1 {
            deferred.push((item.path, planner.clone_row(&item, false)));
        } else {
            candidates.push((
                scan::measure(item.path, &HashSet::new(), deadline).bytes,
                key,
                item,
            ));
        }
    }
    candidates.sort_by_key(|(n, _, _)| std::cmp::Reverse(*n));
    for (_, key, item) in candidates {
        let group = names.get_mut(&key).unwrap();
        let keeper = group.iter().any(|p| {
            !p.starts_with(item.path)
                && p.join(".git").is_dir()
                && git(p, &["remote", "get-url", "origin"])
                    .and_then(|url| origin::repository(&url))
                    .is_ok_and(|repo| repo.eq_ignore_ascii_case(&key))
        });
        let row = planner.clone_row(&item, keeper);
        if row.is_ok() {
            group.remove(item.path);
        }
        record(p, "clone", item.path, row, cfg, discovery);
    }
    deferred.sort_by_key(|(p, _)| *p);
    for (path, result) in deferred {
        record(p, "clone", path, result, cfg, discovery);
    }
    if planner.remote.missing {
        p.notes.push("Pull requests not checked (GitHub CLI gh not found): only checkouts whose head is an ancestor of the published default branch qualify, by local Git ancestry; closed, squash-merged and abandoned work stays held.".into());
    }
    Ok(())
}
