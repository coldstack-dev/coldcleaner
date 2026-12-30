use crate::{
    git::{self, Result, valid_oid},
    json::checked,
};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::process::{Command, Stdio};

pub const DENIED: &str =
    "UNIQUE: GitHub access denied. Check gh auth status and Git read access on the controller.";
pub const UNAVAILABLE: &str = "GitHub CLI gh not found";
const HOST: &str = "github.com";

pub fn repository(url: &str) -> Result<String> {
    let path =
        if let Some((server, value)) = url.strip_prefix("git@").and_then(|s| s.split_once(':')) {
            if !server.eq_ignore_ascii_case(HOST) {
                return Err("origin must be GitHub".into());
            }
            value
        } else {
            let (scheme, location) = url.split_once("://").ok_or("origin must be GitHub")?;
            let (authority, path) = location.split_once('/').ok_or("origin must be GitHub")?;
            let hostname = authority
                .rsplit('@')
                .next()
                .unwrap()
                .split(':')
                .next()
                .unwrap();
            if !matches!(scheme, "https" | "ssh" | "git") || !hostname.eq_ignore_ascii_case(HOST) {
                return Err("origin must be GitHub".into());
            }
            path.trim_start_matches('/')
        };
    let value = path.strip_suffix(".git").unwrap_or(path);
    let valid = |s: &str| {
        !matches!(s, "" | "." | "..")
            && s.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
    };
    if !value
        .split_once('/')
        .is_some_and(|(owner, name)| valid(owner) && valid(name))
    {
        return Err("invalid GitHub repository".into());
    }
    Ok(value.to_owned())
}

fn denied(err: &[u8]) -> bool {
    let s = String::from_utf8_lossy(err).to_ascii_lowercase();
    [
        "authentication failed",
        "could not read username",
        "terminal prompts disabled",
        "permission denied (publickey",
        "gh auth login",
        "not logged into",
        "http 401",
        "requested url returned error: 401",
        "requested url returned error: 403",
    ]
    .iter()
    .any(|k| s.contains(k))
}

#[derive(Default, Clone)]
pub struct Published {
    pub refs: BTreeSet<String>,
    pub main: Option<String>,
}

impl Published {
    fn parse(list: &str) -> Result<Self> {
        let mut refs = BTreeMap::new();
        for line in list.lines() {
            let mut pair = line.split_whitespace();
            let oid = pair
                .next()
                .filter(|s| valid_oid(s))
                .ok_or("invalid origin listing")?;
            let name = pair.next().ok_or("invalid origin listing")?;
            if pair.next().is_some() || refs.insert(name, oid.to_owned()).is_some() {
                return Err("invalid origin listing".into());
            }
        }
        let main = refs.get("HEAD").cloned().or_else(|| {
            match (refs.get("refs/heads/main"), refs.get("refs/heads/master")) {
                (Some(oid), None) | (None, Some(oid)) => Some(oid.clone()),
                _ => None,
            }
        });
        Ok(Self {
            refs: refs.into_values().collect(),
            main,
        })
    }

    pub fn lookup(repo: &str) -> Result<Self> {
        let url = format!("https://github.com/{repo}.git");
        let run = |args: &[&str]| {
            let mut cmd = git::command();
            if std::env::var_os("GIT_ALLOW_PROTOCOL").is_none() {
                cmd.env("GIT_ALLOW_PROTOCOL", "https");
            }
            cmd.args([
                "-c",
                "http.lowSpeedLimit=1",
                "-c",
                "http.lowSpeedTime=30",
                "ls-remote",
            ])
            .args(args)
            .arg("--")
            .arg(&url)
            .output()
            .map_err(|e| e.to_string())
        };
        let effective = run(&["--get-url"])?;
        if !effective.status.success()
            || !repository(String::from_utf8_lossy(&effective.stdout).trim())?
                .eq_ignore_ascii_case(repo)
        {
            return Err("origin URL is rewritten to another repository".into());
        }
        let result = run(&[])?;
        if !result.status.success() {
            if denied(&result.stderr) {
                return Err(DENIED.into());
            }
            if String::from_utf8_lossy(&result.stderr).contains("remote: Repository not found.") {
                return Err(format!("UNIQUE: GitHub repository not found: {repo}"));
            }
            return Err(format!(
                "Git origin lookup failed for https://github.com/{repo} (exit {})",
                result.status.code().unwrap_or(1)
            ));
        }
        Self::parse(std::str::from_utf8(&result.stdout).map_err(|e| e.to_string())?)
    }
}

pub struct Pull {
    pub state: String,
    pub head: String,
    pub url: String,
}

fn github(args: &[&str]) -> Result<String> {
    let out = Command::new("gh")
        .args(["api", "--hostname", HOST])
        .args(args)
        .stdin(Stdio::null())
        .env("GH_PROMPT_DISABLED", "1")
        .env("GH_TELEMETRY", "false")
        .output()
        .map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                UNAVAILABLE.to_owned()
            } else {
                e.to_string()
            }
        })?;
    if out.status.code() == Some(4) || denied(&out.stderr) {
        return Err(DENIED.into());
    }
    if !out.status.success() {
        return Err("GitHub PR inventory incomplete".into());
    }
    String::from_utf8(out.stdout).map_err(|e| e.to_string())
}

pub fn merged(repo: &str, head: &str, main: &str) -> bool {
    valid_oid(head)
        && valid_oid(main)
        && github(&[
            &format!("repos/{repo}/compare/{main}...{head}"),
            "--jq",
            ".status",
        ])
        .is_ok_and(|s| matches!(s.trim(), "behind" | "identical"))
}

const FIELDS: &str =
    "nodes{state headRefOid url headRepository{nameWithOwner}} pageInfo{hasNextPage endCursor}";
const INVALID: &str = "GitHub PR inventory contains an invalid page";

fn add_page(page: &Value, repo: &str, rows: &mut Vec<Pull>) -> Result<Option<String>> {
    let nodes = page["nodes"].as_array().ok_or(INVALID)?;
    let next = page["pageInfo"]["hasNextPage"].as_bool().ok_or(INVALID)?;
    for item in nodes {
        let state = item["state"]
            .as_str()
            .filter(|s| matches!(*s, "OPEN" | "CLOSED" | "MERGED"))
            .ok_or(INVALID)?;
        let head = item["headRefOid"]
            .as_str()
            .filter(|s| valid_oid(s))
            .ok_or(INVALID)?;
        let url = item["url"]
            .as_str()
            .filter(|u| u.starts_with("https://github.com/"))
            .ok_or(INVALID)?;
        if item["headRepository"].is_null() {
            continue;
        }
        let source = item["headRepository"]["nameWithOwner"]
            .as_str()
            .ok_or(INVALID)?;
        if !repo.eq_ignore_ascii_case(source) {
            continue;
        }
        let row = Pull {
            state: state.into(),
            head: head.into(),
            url: url.into(),
        };
        if let Some(old) = rows.iter_mut().find(|r| r.url == url) {
            if old.state != "OPEN" {
                *old = row;
            }
        } else {
            rows.push(row);
        }
    }
    if !next {
        return Ok(None);
    }
    Ok(Some(
        page["pageInfo"]["endCursor"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or(INVALID)?
            .into(),
    ))
}

pub fn pulls(source: &str, branch: &str, head: &str) -> Result<Vec<Pull>> {
    let mut rows = Vec::new();
    if head.is_empty() && branch.is_empty() {
        return Ok(rows);
    }
    let mut target = Some(source.to_owned());
    let mut visited = BTreeSet::new();
    while let Some(repo) = target.take() {
        if !visited.insert(repo.to_ascii_lowercase()) {
            return Err("cyclic GitHub repository parent".into());
        }
        let (owner, name) = repo.split_once('/').ok_or(INVALID)?;
        for (field, value) in [("branch", branch), ("head", head)] {
            if value.is_empty() {
                continue;
            }
            let selection = if field == "branch" {
                format!("pullRequests(headRefName:$value,first:100,after:$cursor){{{FIELDS}}}")
            } else {
                format!(
                    "object(expression:$value){{... on Commit{{associatedPullRequests(first:100,after:$cursor){{{FIELDS}}}}}}}"
                )
            };
            let query = format!(
                "query($owner:String!,$name:String!,$value:String!,$cursor:String){{repository(owner:$owner,name:$name){{nameWithOwner parent{{nameWithOwner}} {selection}}}}}"
            );
            let mut args = vec![
                "graphql".to_owned(),
                "-f".into(),
                format!("query={query}"),
                "-f".into(),
                format!("owner={owner}"),
                "-f".into(),
                format!("name={name}"),
                "-f".into(),
                format!("value={value}"),
            ];
            let mut cursors = BTreeSet::new();
            loop {
                let data = checked(&github(
                    &args.iter().map(String::as_str).collect::<Vec<_>>(),
                )?)?;
                let root = &data["data"]["repository"];
                if data["errors"].as_array().is_some_and(|a| !a.is_empty())
                    || !root["nameWithOwner"]
                        .as_str()
                        .is_some_and(|v| v.eq_ignore_ascii_case(&repo))
                    || root.get("parent").is_none()
                {
                    return Err("GitHub PR inventory incomplete".into());
                }
                if !root["parent"].is_null() {
                    let parent = root["parent"]["nameWithOwner"].as_str().ok_or(INVALID)?;
                    target = Some(repository(&format!("https://github.com/{parent}"))?);
                }
                let page = if field == "branch" {
                    &root["pullRequests"]
                } else {
                    if root.get("object") == Some(&Value::Null) {
                        break;
                    }
                    &root["object"]["associatedPullRequests"]
                };
                let Some(cursor) = add_page(page, source, &mut rows)? else {
                    break;
                };
                if !cursors.insert(cursor.clone()) {
                    return Err("GitHub PR inventory pagination did not advance".into());
                }
                args.truncate(9);
                args.push("-f".into());
                args.push(format!("cursor={cursor}"));
            }
        }
    }
    Ok(rows)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn origin_must_be_github_and_is_normalized() {
        for input in [
            format!("git@{HOST}:org/repo.git"),
            format!("https://{HOST}/org/repo"),
            format!("ssh://git@{HOST}/org/repo.git"),
        ] {
            assert_eq!(repository(&input).unwrap(), "org/repo");
        }
        for input in [
            "file:///a",
            "https://github.com.example/a/b",
            "https://example.org",
            "https://github.com/a/..",
            &format!("git@{HOST}:a/x/more"),
        ] {
            assert!(repository(input).is_err());
        }
    }
    #[test]
    fn ambiguous_default_branch_is_not_proof() {
        let oid = "c".repeat(40);
        let data = format!("{oid} refs/heads/main\n{oid} refs/heads/master");
        assert!(Published::parse(&data).unwrap().main.is_none());
        assert_eq!(
            Published::parse(&format!("{data}\n{oid} HEAD"))
                .unwrap()
                .main,
            Some(oid)
        );
        assert!(Published::parse("bad HEAD").is_err());
    }
    #[test]
    fn ambiguous_pr_pages_fail_closed() {
        assert!(
            add_page(
                &json!({"nodes":[],"pageInfo":{"hasNextPage":true}}),
                "org/repo",
                &mut Vec::new()
            )
            .is_err()
        );
        assert!(
            add_page(
                &json!({"pageInfo":{"hasNextPage":false}}),
                "org/repo",
                &mut Vec::new()
            )
            .is_err()
        );
    }
}
