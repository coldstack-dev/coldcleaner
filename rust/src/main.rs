mod activity;
#[cfg(unix)]
mod archive;
mod git;
mod holds;
mod inventory;
mod json;
mod origin;
mod outputs;
mod platform;
mod reclaim;
mod reflink;
mod report;
mod retire;
mod rules;
mod scan;
mod sessions;
mod status;
#[cfg(windows)]
mod windows;

use platform::*;
use rules::Config;
use serde_json::{Value, json};
use std::ffi::OsString;
use std::path::PathBuf;
use std::process::ExitCode;

const HELP: &str = "coldcleaner-rs [command] [options]

  doctor             Check local tools, process inventory and storage
  check-rules        Validate rules offline
  status             Inspect disk usage and the last report
  reclaim            Preview local cleanup with no removals
  reflink [ROOT...]  Preview duplicate files in Git worktrees
  verify-archives    Check archive contents without extracting them

  --json             Emit schema version 1
  --rules FILE       Read a specific rules file
  --host NAME        Select a configured host
  --local            Inspect the named host on this machine
  --report-dir DIR   Override the report directory
  --agents           Preview local agent build outputs without rules
  --no-gh            Avoid GitHub queries
  --approved-only    Require approval on each item in the preview
  --no-cache         Read disk state directly (always on for native scans)
  --deep             Check SHA-256 recovery digests
  --limit N          Inspect the first N archives
  --min-bytes N      Minimum duplicate file size (default 4096)
  --apply            Request kernel-atomic deduplication (reflink only)";

#[derive(Default)]
pub struct Args {
    command: String,
    json: bool,
    rules: Option<PathBuf>,
    host: Option<String>,
    on_this_host: bool,
    reports: Option<PathBuf>,
    agents: bool,
    no_gh: bool,
    no_cache: bool,
    approved_only: bool,
    apply: bool,
    deep: bool,
    limit: Option<usize>,
    min_bytes: u64,
    paths: Vec<PathBuf>,
}

type Reply = Result<(u8, Value), (u8, String)>;

impl Args {
    fn parse(args: &[OsString]) -> Option<Self> {
        let cmd = args.first()?.to_str()?;
        if !matches!(
            cmd,
            "reclaim" | "check-rules" | "doctor" | "status" | "verify-archives" | "reflink"
        ) {
            return None;
        }
        let mut a = Self {
            command: cmd.into(),
            min_bytes: 4096,
            ..Self::default()
        };
        let mut tokens = args[1..].iter();
        while let Some(arg) = tokens.next() {
            let value = arg.to_str().unwrap_or("");
            let (key, inline) = value
                .split_once('=')
                .map_or((value, None), |(k, v)| (k, Some(v)));
            let mut next = || {
                inline.map(OsString::from).or_else(|| {
                    tokens
                        .next()
                        .cloned()
                        .filter(|s| !s.as_encoded_bytes().starts_with(b"--"))
                })
            };
            match key {
                "--json" if inline.is_none() => a.json = true,
                "--rules" => a.rules = Some(next()?.into()),
                "--host" if cmd != "check-rules" => a.host = Some(next()?.into_string().ok()?),
                "--local"
                    if inline.is_none()
                        && matches!(cmd, "reclaim" | "status" | "doctor" | "reflink") =>
                {
                    a.on_this_host = true
                }
                "--report-dir" if matches!(cmd, "reclaim" | "status" | "doctor") => {
                    a.reports = Some(next()?.into())
                }
                "--apply" if inline.is_none() && matches!(cmd, "reclaim" | "reflink") => {
                    a.apply = true
                }
                "--agents" if inline.is_none() && cmd == "reclaim" => a.agents = true,
                "--no-gh" if inline.is_none() && cmd == "reclaim" => a.no_gh = true,
                "--no-cache"
                    if inline.is_none() && matches!(cmd, "reclaim" | "verify-archives") =>
                {
                    a.no_cache = true
                }
                "--approved-only" if inline.is_none() && cmd == "reclaim" => a.approved_only = true,
                "--deep" if inline.is_none() && cmd == "verify-archives" => a.deep = true,
                "--limit" if cmd == "verify-archives" => {
                    a.limit = Some(next()?.to_str()?.parse::<i64>().ok()?.max(0) as usize)
                }
                "--min-bytes" if cmd == "reflink" => {
                    a.min_bytes = next()?.to_str()?.parse().ok()?
                }
                "--" if cmd == "reflink" => {
                    a.paths.extend(tokens.map(PathBuf::from));
                    break;
                }
                _ if cmd == "reflink" && !arg.as_encoded_bytes().starts_with(b"-") => {
                    a.paths.push(PathBuf::from(arg))
                }
                _ => return None,
            }
        }
        Some(a)
    }
}

fn checkout() -> Option<PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let root = exe.ancestors().nth(4)?;
    if !exe.starts_with(root.join("rust/target")) || !root.join("rust/Cargo.toml").is_file() {
        return None;
    }
    Some(root.to_owned())
}

fn default_rules() -> PathBuf {
    if let Some(file) = checkout()
        .map(|p| p.join("rules.toml"))
        .filter(|p| p.is_file())
    {
        return file;
    }
    std::env::var_os("XDG_CONFIG_HOME")
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| home().join(".config"))
        .join("coldcleaner/rules.toml")
}

fn refuse_cleanup(cfg: &Value) -> (u8, String) {
    if cfg["live"].as_array().is_none_or(Vec::is_empty) {
        let tiers = if rules::strings(&cfg["agent_worktree_hosts"])
            .next()
            .is_some()
        {
            "worktree, clone, archive, rebuild, dehydrate or cold-archive"
        } else {
            "worktree, clone, archive or rebuild"
        };
        return (
            1,
            format!("coldcleaner: reclaim --apply refused: none of {tiers} is listed in live"),
        );
    }
    (1,"coldcleaner: standalone reclaim is preview only. Use a verified controller for approved changes.".into())
}

fn execute(a: &Args) -> Reply {
    let cmd = a.command.as_str();
    let rules = a.rules.clone().unwrap_or_else(default_rules);
    if cmd == "reflink" && !a.paths.is_empty() && (a.host.is_some() || a.on_this_host) {
        return Err((
            2,
            "coldcleaner: reflink does not combine positional paths with --host or --local".into(),
        ));
    }
    if cmd == "reflink" && !a.paths.is_empty() {
        return reflink::positional(a, &rules);
    }
    if a.agents && cfg!(windows) {
        return Err((1,"Windows does not support --agents, dehydrate or cold-archive. Use explicit rules with kind = \"powershell\" for ordinary worktrees and archives.".into()));
    }
    let preset = cmd == "reclaim"
        && (a.agents
            || a.rules.is_none()
                && !exists(&rules)
                && a.host.as_deref().is_none_or(|s| s == "local"));
    if preset
        && (a.apply
            || a.on_this_host
            || a.rules.is_some()
            || a.agents && a.host.is_some()
            || cfg!(windows))
    {
        if !a.agents {
            return Err((
                2,
                format!(
                    "coldcleaner: {}: rules file missing. Specify a file with --rules.",
                    path_text(&rules)
                ),
            ));
        }
        return Err((2,"coldcleaner: --agents is a local POSIX preview only. Explicit rules are required for cleanup.".into()));
    }
    if a.on_this_host && a.host.is_none() {
        return Err((
            if cmd == "reflink" { 1 } else { 2 },
            "coldcleaner: --local needs --host naming this machine".into(),
        ));
    }
    let mut cfg = if preset {
        Config::preset().map_err(|e| (2, e))?
    } else {
        Config::load(
            &rules,
            if a.on_this_host {
                a.host.as_deref()
            } else {
                None
            },
        )
        .map_err(|(n, s)| (if cmd == "verify-archives" { 2 } else { n }, s))?
    };
    if let Some(dir) = &a.reports {
        cfg.override_reports(dir)
            .map_err(|e| (1, format!("coldcleaner: {e}")))?;
    }
    if a.approved_only {
        cfg.sha = sha256(format!("[{}, null, true]", quoted(&cfg.sha)));
    }
    if cmd == "check-rules" {
        return Ok((
            0,
            json!({"schema_version":1,"status":"ok","live":cfg.data["live"],"alert_pct":cfg.data["alert_pct"]}),
        ));
    }
    if cmd == "verify-archives" {
        #[cfg(unix)]
        return archive::verify(&cfg, a);
        #[cfg(windows)]
        return Err((
            2,
            "coldcleaner: archive verification requires a POSIX controller".into(),
        ));
    }
    let names = cfg
        .select(a.host.as_deref(), cmd == "status")
        .map_err(|e| (if cmd == "reflink" { 1 } else { 2 }, e))?;
    if cmd == "reclaim" && a.apply {
        return Err(refuse_cleanup(&cfg.data));
    }
    match cmd {
        "doctor" => status::doctor(&cfg, &names),
        "status" => status::show(&cfg, &names),
        "reclaim" => reclaim::run(&cfg, a, &names),
        "reflink" => reflink::run(&cfg, a, &names),
        _ => Err((2, "unsupported local invocation".into())),
    }
}

fn unreadable_state(host: &Value) -> Option<String> {
    let agents = rules::strings(&host["notes"])
        .filter_map(|note| {
            note.strip_prefix("IN USE: ")?
                .split_once(" state unreadable, protecting every candidate: ")
        })
        .map(|(agent, _)| agent)
        .collect::<Vec<_>>();
    (!agents.is_empty()).then(|| {
        format!(
            "{} state unreadable, so active use could not be checked and every candidate is held as a precaution. The report gives the error.",
            agents.join(", ")
        )
    })
}

fn print_text(cmd: &str, data: &Value) {
    let get = |name: &str| data[name].as_str().unwrap_or_default();
    let rows = |name: &str| data[name].as_array().map(Vec::as_slice).unwrap_or_default();
    match cmd {
        "doctor" => {
            for check in rows("checks") {
                let verdict = if check["ok"] == true { "PASS" } else { "FAIL" };
                println!(
                    "{verdict}  {}  {}",
                    check["name"].as_str().unwrap(),
                    check["detail"].as_str().unwrap()
                );
            }
        }
        "check-rules" => {
            let live = rules::strings(&data["live"]).collect::<Vec<_>>().join(", ");
            println!(
                "OK  live tiers {}  alert {}%",
                if live.is_empty() { "none" } else { &live },
                data["alert_pct"]
            );
        }
        "reflink" => {
            println!(
                "{}  {}  {}  minimum {} bytes",
                get("mode"),
                get("backend"),
                get("status"),
                data["min_bytes"]
            );
            println!(
                "{} worktrees  {} duplicate files  {} bytes reclaimable  {} bytes reclaimed",
                data["worktrees_scanned"],
                data["candidate_files"],
                data["reclaimable_bytes"],
                data["reclaimed_bytes"]
            );
            for item in rows("candidates") {
                println!(
                    "{}  {} bytes  {} from {}",
                    item["action"].as_str().unwrap(),
                    item["bytes"],
                    output(&item["target"]),
                    output(&item["donor"])
                );
            }
        }
        "verify-archives" => {
            println!(
                "{} checked  {} healthy  {} corrupt  {} incomplete  {} unsafe entries",
                data["checked"],
                data["healthy"],
                data["corrupt"],
                data["incomplete"],
                data["unsafe_entries"]
            );
            for item in rows("issues") {
                println!("{}", output(item));
            }
        }
        "status" | "reclaim" => {
            if cmd == "reclaim" {
                println!("Dry run. No files removed or moved.");
            }
            for host in rows("hosts") {
                let name = host["name"].as_str().unwrap_or_default();
                if cmd == "status" {
                    if host["available"] == true {
                        println!(
                            "{name}  {}% used  {} of {} bytes",
                            host["disk_percent"], host["disk_used_bytes"], host["disk_total_bytes"]
                        );
                    }
                } else {
                    println!(
                        "{name}  {} bytes reclaimable  {} skipped",
                        host["would_free_bytes"], host["skipped"]
                    );
                    if host["precaution"] == true
                        && let Some(note) = unreadable_state(host)
                    {
                        println!("{name}  {note}");
                    }
                    for row in host["actions"].as_array().into_iter().flatten() {
                        println!(
                            "  {}  {} bytes  {}",
                            row["action"].as_str().unwrap_or_default(),
                            row["bytes"],
                            output(&row["path"])
                        );
                    }
                    for error in rules::strings(&host["errors"]) {
                        eprintln!("{error}");
                    }
                }
                if let Some(note) = host["attention"].as_str().filter(|n| !n.is_empty()) {
                    println!("ATTENTION  {note}");
                }
            }
            if let Some(path) = data["last_report"]["path"].as_str() {
                println!("Last report  {path}");
            }
            if let Some(path) = data["report"].as_str() {
                println!("Report  {path}");
            }
            if let Some(path) = data["plan"].as_str() {
                println!("Plan  {path}");
            }
        }
        _ => (),
    }
    for note in rules::strings(&data["notes"]) {
        println!("{note}");
    }
    for error in rules::strings(&data["errors"]) {
        eprintln!("{error}");
    }
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    #[cfg(target_os = "linux")]
    if args == ["_proc-scan-v1"] {
        return match activity::process_scan() {
            Ok(()) => ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(2)
            }
        };
    }
    if args.first().is_some_and(|s| s == "_scan-v1") {
        let request = serde_json::from_reader(std::io::stdin().lock()).map_err(|e| e.to_string());
        match request.and_then(|v| scan::bridge(&v)) {
            Ok(v) => {
                println!("{}", output(&v));
                return ExitCode::SUCCESS;
            }
            Err(e) => {
                eprintln!("{e}");
                return ExitCode::from(2);
            }
        }
    }
    if args.iter().any(|s| s == "--help" || s == "-h") {
        println!("{HELP}");
        return ExitCode::SUCCESS;
    }
    if args.len() == 1 && args[0] == "--version" {
        println!("coldcleaner-rs {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let as_json = args.iter().any(|s| s == "--json");
    let parsed = Args::parse(&args);
    let result = match &parsed {
        Some(a) => execute(a),
        None => Err((2, "invalid arguments; see stderr".to_owned())),
    };
    match result {
        Ok((code, value)) => {
            if as_json {
                println!("{}", output(&value));
            } else {
                print_text(&parsed.as_ref().unwrap().command, &value);
            }
            if !as_json && parsed.is_some_and(|a| a.command == "reclaim") {
                return ExitCode::from(match code {
                    1 => 3,
                    2 => 1,
                    _ => 0,
                });
            }
            ExitCode::from(code)
        }
        Err((code, message)) => {
            eprintln!("{message}");
            if as_json {
                println!(
                    "{}",
                    output(
                        &json!({"schema_version":1,"status":if code==1{"refused"}else{"incomplete"},"reason":message})
                    )
                );
            }
            ExitCode::from(
                if as_json || parsed.is_some_and(|a| a.command == "check-rules") {
                    code
                } else {
                    2
                },
            )
        }
    }
}

#[cfg(test)]
mod cli_tests {
    use super::*;
    fn parse(args: &[&str]) -> Option<Args> {
        Args::parse(&args.iter().map(OsString::from).collect::<Vec<_>>())
    }
    #[test]
    fn default_is_read_only() {
        let a = parse(&["reclaim", "--host=local", "--json"]).unwrap();
        assert!(!a.apply);
        assert_eq!(a.host.as_deref(), Some("local"));
    }
    #[test]
    fn live_tiers_never_authorize_standalone_reclaim() {
        let (code, why) = refuse_cleanup(&json!({"live":[],"agent_worktree_hosts":["local"]}));
        assert_eq!(code, 1);
        assert!(why.contains("cold-archive is listed in live"));
        let (code, why) = refuse_cleanup(&json!({"live":["archive"]}));
        assert_eq!(code, 1);
        assert!(why.contains("preview only"));
    }
    #[test]
    fn unreadable_agent_state_is_named_apart_from_busy_items() {
        let busy = json!({"skipped":2,"notes":["T3 not installed","Dehydrate skipped 1 active checkouts"]});
        assert_eq!(unreadable_state(&busy), None);
        assert_eq!(unreadable_state(&json!({"skipped":0,"notes":[]})), None);
        let blocked = json!({"notes":[
            "T3 not installed",
            "IN USE: Codex state unreadable, protecting every candidate: ValueError: no state_*.sqlite in /synthetic/.codex",
            "IN USE: Claude Code state unreadable, protecting every candidate: ValueError: bad session",
        ]});
        let line = unreadable_state(&blocked).unwrap();
        assert!(line.starts_with("Codex, Claude Code state unreadable, so active use"));
        assert!(line.contains("held as a precaution"));
    }
    #[test]
    fn invalid_combinations_fail() {
        for sample in [
            &["reclaim", "--apply=false"],
            &["doctor", "--apply"],
            &["status", "--host"],
            &["reflink", "--min-bytes=-1"],
            &["check-rules", "--agents"],
        ] {
            assert!(parse(sample).is_none());
        }
    }
}
