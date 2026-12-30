use crate::{Reply, platform::*, rules::Config, status::Usage};
use serde_json::{Value, json};
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{self, Write as _};
use std::path::Path;
use time::OffsetDateTime;

const CATEGORIES: [(&str, &str); 8] = [
    ("worktree", "Completed worktrees"),
    ("clone", "Redundant clones"),
    ("scratch", "Scratch and temp"),
    ("test-output", "Test and benchmark outputs"),
    ("artifact", "Archived agent artifacts"),
    ("rebuild", "Rebuildable caches"),
    ("dehydrate", "Archived build artifacts"),
    ("cold-archive", "Archived unfinished worktrees"),
];

pub struct Preview {
    pub name: String,
    pub before: Usage,
    pub after: Usage,
    pub attention: String,
    pub rows: Vec<Value>,
    pub notes: Vec<String>,
    pub errors: Vec<String>,
    pub unlisted: Vec<Value>,
    pub complete: bool,
    pub grew: Vec<Value>,
    pub precaution: bool,
}

impl Preview {
    pub fn new(name: &str, before: Usage) -> Self {
        Self {
            name: name.into(),
            before,
            after: before,
            attention: String::new(),
            rows: Vec::new(),
            notes: Vec::new(),
            errors: Vec::new(),
            unlisted: Vec::new(),
            complete: true,
            grew: Vec::new(),
            precaution: false,
        }
    }
}

fn group(reason: &str) -> &'static str {
    let reason = reason.to_lowercase();
    if reason.contains(" thread uses ") {
        return "active or open";
    }
    if reason.contains(" active session lock:") || reason.contains(" active session marker:") {
        return "marker or lease";
    }
    let groups: &[(&str, &[&str])] = &[
        ("recent", &["recent ", "recently "]),
        (
            "active or open",
            &[
                "in use: active workspace",
                "running process",
                "open file",
                "windows path is open",
                "windows file is mapped",
            ],
        ),
        (
            "marker or lease",
            &[
                ".keep-local",
                "active lease",
                "lease ",
                "leased until",
                "unreadable .coldcleaner-lease",
            ],
        ),
        (
            "GitHub or origin",
            &[
                "origin ",
                "unique: github",
                "unique: unpushed",
                "invalid github",
            ],
        ),
        ("repository owner", &["in use: repository owns"]),
        (
            "Git state",
            &[
                "git ",
                "unique:",
                "in use: uncommitted",
                "in use: open pull request",
                "in use: work is neither",
            ],
        ),
        (
            "links or metadata",
            &["symlink", "hard link", "extended attribute", "ntfs "],
        ),
        ("scheduler", &["scheduler "]),
        ("package cache", &["package cache"]),
        ("vanished", &["no longer exists"]),
        ("protected", &["protected location"]),
    ];
    groups
        .iter()
        .find(|(_, starts)| starts.iter().any(|s| reason.starts_with(s)))
        .map(|(key, _)| *key)
        .unwrap_or("other")
}

pub fn item_id(name: &str, tier: &str, path: &Path, head: &str, info: &Value) -> String {
    let mut key = format!("[{}, {}, ", quoted(name), quoted(tier));
    python_string(path.as_os_str(), &mut key);
    write!(
        key,
        ", {head}, {}]",
        quoted(info["digest"].as_str().unwrap())
    )
    .unwrap();
    sha256(&key)[..16].into()
}

pub fn with_links(mut row: Value, info: &Value) -> Value {
    if info["linked_outside"]["files"] != 0 {
        row["linked_outside"] = info["linked_outside"].clone();
    }
    row
}

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}
fn bytes(row: &Value) -> u64 {
    row["bytes"].as_u64().unwrap_or(0)
}
fn held_bytes(row: &Value) -> u64 {
    row["allocated_bytes"]
        .as_u64()
        .unwrap_or_else(|| bytes(row))
}
fn increment(v: &mut Value, key: &str, n: u64) {
    v[key] = json!(v[key].as_u64().unwrap_or(0) + n);
}
fn quarantine(row: &Value) -> bool {
    row["action"] == "would remove" && row["quarantine_days"].as_u64().unwrap_or(0) > 0
}
fn outermost(mut rows: Vec<&Value>) -> Vec<&Value> {
    let mut seen = HashSet::new();
    rows.reverse();
    rows.sort_by_key(|v| s(v, "path").len());
    rows.retain(|v| {
        let p = Path::new(s(v, "path"));
        if p.ancestors().any(|a| seen.contains(a)) {
            return false;
        }
        seen.insert(p);
        true
    });
    rows
}

fn managed(preview: &Preview) -> Value {
    let managed = outermost(
        preview
            .rows
            .iter()
            .filter(|r| {
                matches!(
                    s(r, "tier"),
                    "worktree" | "clone" | "archive" | "cold-archive" | "dehydrate"
                ) && r["reason"] != "package caches are excluded"
            })
            .collect(),
    );
    let incomplete = !preview.errors.is_empty()
        || preview.rows.iter().any(|r| {
            r["action"] == "error" || s(r, "reason").starts_with("UNIQUE: GitHub access denied")
        });
    if incomplete && managed.is_empty() {
        return json!({"bytes":null,"coverage":"unavailable"});
    }
    let partial = incomplete
        || preview
            .notes
            .iter()
            .any(|note| note.contains("skip sizes") || note.starts_with("Unreadable, skipped"));
    json!({"bytes":managed.iter().map(|r|held_bytes(r)).sum::<u64>(),"coverage":if partial{"partial"}else{"complete"}})
}

fn summary(preview: &Preview, categories: &mut Value, items: &mut Vec<Value>) -> Value {
    let (skips, actions): (Vec<_>, Vec<_>) =
        preview.rows.iter().partition(|r| r["action"] == "skip");
    let mut rows = Vec::new();
    let mut inventory = 0u64;
    for row in &actions {
        if row["tier"] == "inventory" {
            inventory += bytes(row);
        }
        if row["id"].is_string() {
            items.push(json!({"id":row["id"],"host":preview.name,"tier":row["tier"],"path":row["path"],"bytes":row["bytes"],
                "approval":row["approval"],"rule":row["rule"],"reason":row["reason"]}));
        }
        if s(row, "action").starts_with("would ") && !quarantine(row) {
            rows.push(*row);
        }
    }
    if rows.iter().any(|r| r["tier"] == "dehydrate") {
        rows = outermost(rows);
    }
    let mut holds = json!({});
    for row in &skips {
        increment(&mut holds, group(s(row, "reason")), 1);
    }
    let mut outside = json!({"bytes":0,"items":0});
    let mut unknown = outside.clone();
    let mut totals = BTreeMap::new();
    let mut would_free = 0u64;
    for row in rows {
        let key = if row["tier"] == "archive" {
            s(row, "category")
        } else {
            s(row, "tier")
        };
        let n = bytes(row);
        would_free += n;
        if let Some(entry) = categories.get_mut(key) {
            increment(entry, "items", 1);
            increment(entry, "reclaimable_bytes", n);
        }
        let entry = match s(row, "local_policy") {
            "unknown" => &mut unknown,
            "outside" => &mut outside,
            _ => totals
                .entry(key)
                .or_insert_with(|| json!({"category":key,"items":0,"bytes":0})),
        };
        increment(entry, "items", 1);
        increment(entry, "bytes", n);
    }
    let mut top = totals.into_values().collect::<Vec<_>>();
    top.sort_by_key(|r| std::cmp::Reverse(bytes(r)));
    top.truncate(3);
    let mut host = json!({"name":preview.name,"disk_before_percent":preview.before.percent,"disk_after_percent":preview.after.percent,
        "unreachable":false,"attention":preview.attention,"managed_artifacts":managed(preview),"would_free_bytes":would_free,"acted_bytes":0,
        "errors":preview.errors,"notes":preview.notes,"skipped":skips.len(),"actions":actions,"unlisted":preview.unlisted,"unlisted_complete":preview.complete,"grew":preview.grew});
    if !preview.rows.is_empty() {
        host["overview"] = json!({"top_categories":top,"holds":holds,"inventory_bytes":inventory,"outside_local_policy":outside,"local_policy_unknown":unknown});
    }
    if preview.precaution {
        host["precaution"] = json!(true);
    }
    host
}

fn cell(text: &str) -> String {
    let text = text.replace('|', "\\|").replace(['\n', '\r'], " ");
    if !text.contains('\0') {
        return text;
    }
    let mut value = String::new();
    for c in text.chars() {
        if c == '\0' {
            value.push_str("\\udc");
        } else {
            value.push(c);
        }
    }
    value
}

fn size(n: u64) -> String {
    format!("{:.2} GiB ({n} bytes)", n as f64 / 1073741824.0)
}
fn usage(d: Usage) -> String {
    format!("{:.2}% ({} of {})", d.percent, size(d.used), size(d.total))
}
fn table<'a>(out: &mut String, rows: impl Iterator<Item = &'a Value>) {
    out.push_str("\n| Tier | Action | Path | Bytes | Reason |\n| --- | --- | --- | ---: | --- |\n");
    for row in rows {
        let action = if quarantine(row) {
            "would quarantine"
        } else {
            s(row, "action")
        };
        writeln!(
            out,
            "| {} | {} | {} | {} | {} |",
            s(row, "tier"),
            cell(action),
            cell(s(row, "path")),
            bytes(row),
            cell(s(row, "reason"))
        )
        .unwrap();
    }
}

fn kept_by_links(out: &mut String, rows: &[Value]) {
    let mut rows: Vec<_> = rows
        .iter()
        .filter(|r| r["linked_outside"].is_object())
        .collect();
    if rows.is_empty() {
        return;
    }
    rows.sort_by_key(|r| std::cmp::Reverse(bytes(&r["linked_outside"])));
    out.push_str("\n### Space kept by links outside a proposal\n\nThese files also have names outside the proposed path, so removing that path alone keeps their blocks in use. The scan counted the other names but did not look for them.\n\n| Path | Bytes kept | Files | Largest files |\n| --- | ---: | ---: | --- |\n");
    for row in rows {
        let kept = &row["linked_outside"];
        let mut files: Vec<_> = kept["largest"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|item| {
                let plural = if item["other_names"] == 1 { "" } else { "s" };
                format!(
                    "{}: {} bytes, {} other name{plural}",
                    s(item, "path"),
                    item["bytes"],
                    item["other_names"]
                )
            })
            .collect();
        let more = kept["files"].as_u64().unwrap_or(0) - files.len() as u64;
        if more > 0 {
            files.push(format!("{more} more"));
        }
        writeln!(
            out,
            "| {} | {} | {} | {} |",
            cell(s(row, "path")),
            kept["bytes"],
            kept["files"],
            cell(&files.join("; "))
        )
        .unwrap();
    }
}

const SIZES: &str = "Sizes: proposed and completed removals, and their totals, count the disk space that removing each path alone releases. Skipped, held, quarantined and report-only items, and managed bytes, count all space allocated to the path. Windows sizes are estimated from logical file sizes. Snapshots and shared extents can still keep space in use.";

fn render(data: &Value, previews: &[Preview], sha: &str, dt: OffsetDateTime) -> String {
    let mut out = format!(
        "# coldcleaner {:04}-{:02}-{:02} {:02}:{:02}:{:02} UTC\n\n",
        dt.year(),
        dt.month() as u8,
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second()
    );
    if let Some(code) = data["code"].as_str() {
        writeln!(out, "Code: {}\n", cell(code)).unwrap();
    }
    let names = previews
        .iter()
        .map(|p| p.name.as_str())
        .collect::<Vec<_>>()
        .join(", ");
    writeln!(out,"Rules: sha256 {sha}\n\nCommand: reclaim\n\nHosts: {names}\n\nMode: dry run. Standalone preview only. No cleanup authorization.\n\n{SIZES}\n").unwrap();
    out.push_str("## Totals by category\n\n| Category | Items | Reclaimable bytes | Acted bytes |\n| --- | ---: | ---: | ---: |\n");
    let mut categories = CATEGORIES;
    categories.sort_by_key(|(k, _)| {
        std::cmp::Reverse(
            data["categories"][k]["reclaimable_bytes"]
                .as_u64()
                .unwrap_or(0),
        )
    });
    for (key, title) in categories {
        let row = &data["categories"][key];
        if row.is_null() {
            continue;
        }
        writeln!(
            out,
            "| {title} | {} | {} | 0 |",
            row["items"], row["reclaimable_bytes"]
        )
        .unwrap();
    }
    for (idx, p) in previews.iter().enumerate() {
        let host = &data["hosts"][idx];
        writeln!(
            out,
            "\n## {}\n\nBefore: {}\n\nAfter: {}\n\nWould free: {}\n",
            p.name,
            usage(p.before),
            usage(p.after),
            size(host["would_free_bytes"].as_u64().unwrap())
        )
        .unwrap();
        if !p.attention.is_empty() {
            writeln!(out, "- ATTENTION: {}", cell(&p.attention)).unwrap();
        }
        let managed = &host["managed_artifacts"];
        let observed = managed["bytes"]
            .as_u64()
            .map(|n| format!("{}; coverage {}", size(n), s(managed, "coverage")))
            .unwrap_or_else(|| "unavailable".into());
        writeln!(out, "Managed agent-artifact bytes: {observed}\n").unwrap();
        for error in &p.errors {
            writeln!(out, "- {}", cell(error)).unwrap();
        }
        for note in &p.notes {
            writeln!(out, "- Note: {}", cell(note)).unwrap();
        }
        table(&mut out, p.rows.iter().filter(|r| r["action"] != "skip"));
        kept_by_links(&mut out, &p.rows);
        let mut skips = p
            .rows
            .iter()
            .filter(|r| r["action"] == "skip")
            .collect::<Vec<_>>();
        writeln!(
            out,
            "\n### Skipped: {}\n\n| Reason | Count | Bytes |\n| --- | ---: | ---: |",
            skips.len()
        )
        .unwrap();
        let mut reasons = BTreeMap::new();
        for row in &skips {
            let counts = reasons.entry(s(row, "reason")).or_insert((0, 0u64));
            counts.0 += 1;
            counts.1 += bytes(row);
        }
        let mut reasons = reasons.into_iter().collect::<Vec<_>>();
        reasons.sort_by_key(|(_, v)| std::cmp::Reverse(v.0));
        for (reason, (count, n)) in reasons.iter().take(20) {
            writeln!(out, "| {} | {count} | {n} |", cell(reason)).unwrap();
        }
        out.push_str("\nLargest 20 skipped:\n");
        skips.sort_by_key(|r| std::cmp::Reverse(bytes(r)));
        table(&mut out, skips.into_iter().take(20));
        if !p.unlisted.is_empty() || !p.complete {
            out.push_str("\n### Large unlisted folders, report only\n");
            if !p.complete {
                out.push_str("\nThe scan was incomplete. Some sizes are lower bounds.\n");
            }
            out.push_str("\n| Path | GiB | Hint |\n| --- | ---: | --- |\n");
            for row in &p.unlisted {
                writeln!(
                    out,
                    "| {} | {:.2} | {} |",
                    cell(s(row, "path")),
                    bytes(row) as f64 / 1073741824.0,
                    cell(s(row, "hint"))
                )
                .unwrap();
            }
        }
    }
    out
}

fn save_new(path: &Path, data: &str) -> io::Result<()> {
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    }
    let mut f = opts.open(path)?;
    f.write_all(data.as_bytes())?;
    f.sync_all()
}

pub fn finish(cfg: &Config, code: Option<String>, previews: Vec<Preview>, no_cache: bool) -> Reply {
    let mut categories = json!({});
    for (key, _) in CATEGORIES {
        categories[key] = json!({"items":0,"reclaimable_bytes":0,"acted_bytes":0});
    }
    let mut items = Vec::new();
    let hosts = previews
        .iter()
        .map(|p| summary(p, &mut categories, &mut items))
        .collect::<Vec<_>>();
    for key in ["rebuild", "dehydrate", "cold-archive"] {
        if categories[key]["items"] == 0 {
            categories.as_object_mut().unwrap().remove(key);
        }
    }
    let mut exit = if previews
        .iter()
        .any(|p| !p.errors.is_empty() || p.rows.iter().any(|row| row["action"] == "error"))
    {
        2
    } else if previews.iter().any(|p| !p.attention.is_empty()) {
        1
    } else {
        0
    };
    let mut data = json!({"schema_version":1,"mode":"dry-run","code":code,"report":null,"plan":null,"errors":[],"categories":categories,"hosts":hosts});
    if no_cache || cfg.preview {
        data["scan_cache"] = json!({"status":"bypassed","hits":0,"misses":0,"pruned":0});
    } else if cfg!(windows) {
        data["scan_cache"] = json!({"status":"unsupported","hits":0,"misses":0,"pruned":0,
            "fallback_reason":"archive scan cache disabled on Windows (st_ctime_ns is creation time, not inode change time)"});
    }
    let dt = OffsetDateTime::now_utc();
    let id = sha256(format!(
        "{}-{}",
        dt.unix_timestamp_nanos(),
        std::process::id()
    ));
    let base = format!(
        "{:04}-{:02}-{:02}-{:02}{:02}{:02}-{:06}-{}",
        dt.year(),
        dt.month() as u8,
        dt.day(),
        dt.hour(),
        dt.minute(),
        dt.second(),
        dt.microsecond(),
        &id[..32]
    );
    let dir = Path::new(cfg.data["report_dir"].as_str().unwrap());
    let report = dir.join(format!("{base}.md"));
    let plan = dir.join(format!("{base}.plan.json"));
    let mut save = || -> Result<(), String> {
        if !dir.is_absolute()
            || dir
                .components()
                .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            return Err("unsafe report directory".into());
        }
        unlinked(dir)?;
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
        unlinked(dir)?;
        save_new(&report, &render(&data, &previews, &cfg.sha, dt)).map_err(|e| e.to_string())?;
        data["report"] = json!(path_text(&report));
        save_new(
            &plan,
            &output(&json!({"rules_sha256":cfg.sha,"items":items})),
        )
        .map_err(|e| e.to_string())?;
        data["plan"] = json!(path_text(&plan));
        Ok(())
    };
    if let Err(e) = save() {
        exit = 2;
        let what = if data["report"].is_null() {
            "Report"
        } else {
            "Plan"
        };
        let which = if previews.is_empty() {
            &mut data["errors"]
        } else {
            &mut data["hosts"][0]["errors"]
        };
        which
            .as_array_mut()
            .unwrap()
            .push(json!(format!("{what} not written: {e}")));
    }
    data["status"] = json!(["ok", "attention", "incomplete"][exit as usize]);
    Ok((exit, data))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn groups_match_report() {
        assert_eq!(group("lease held"), "marker or lease");
        assert_eq!(group("Cursor thread uses /work"), "active or open");
        assert_eq!(group("symlink to system"), "links or metadata");
    }
    #[test]
    fn overlapping_build_is_not_counted_twice() {
        let paths = [
            json!({"path":"/project/target"}),
            json!({"path":"/project"}),
            json!({"path":"/projects"}),
        ];
        assert_eq!(outermost(paths.iter().collect()).len(), 2);
    }
    #[test]
    fn managed_storage_counts_what_proposals_still_hold() {
        let disk = Usage {
            total: 100,
            used: 50,
            percent: 50.0,
        };
        let mut preview = Preview::new("local", disk);
        preview.rows = vec![
            json!({"tier":"archive","action":"would remove","path":"/a","bytes":10,"allocated_bytes":70,"quarantine_days":7}),
            json!({"tier":"clone","action":"would remove clone","path":"/b","bytes":20,"allocated_bytes":80}),
            json!({"tier":"worktree","action":"skip","path":"/c","bytes":5}),
            json!({"tier":"rebuild","action":"would delete rebuildable cache","path":"/c/target","bytes":1,"allocated_bytes":3}),
        ];
        assert_eq!(
            managed(&preview),
            json!({"bytes":155,"coverage":"complete"})
        );
    }
    #[test]
    fn linked_files_explain_kept_space_largest_first() {
        let info = |files: u64, bytes: u64, name: &str, other: u64| json!({"linked_outside":{"files":files,"bytes":bytes,"largest":[{"path":name,"bytes":70,"other_names":other}]}});
        let rows = [
            with_links(json!({"path":"/a"}), &info(1, 70, "a/x|y", 1)),
            with_links(json!({"path":"/b"}), &info(3, 90, "b/z", 2)),
            with_links(
                json!({"path":"/c"}),
                &json!({"linked_outside":{"files":0,"bytes":0,"largest":[]}}),
            ),
        ];
        let mut out = String::new();
        kept_by_links(&mut out, &rows);
        assert!(out.ends_with(
            "| /b | 90 | 3 | b/z: 70 bytes, 2 other names; 2 more |\n| /a | 70 | 1 | a/x\\|y: 70 bytes, 1 other name |\n"
        ));
        out.clear();
        kept_by_links(&mut out, &rows[2..]);
        assert!(out.is_empty());
    }
    #[test]
    fn quoted_table_rows_do_not_inject_headers() {
        assert_eq!(cell("item|\n## private"), "item\\| ## private");
        assert_eq!(cell("bad\0ff"), "bad\\udcff");
    }
}
