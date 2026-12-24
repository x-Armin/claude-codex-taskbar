//! Gemini (Antigravity) subscription limits, read through the installed `agy` CLI
//! (`agy usage --json`).
//!
//! Credentials are never touched directly; the official CLI manages its own login and
//! returns structured quota data on stdout.

use super::keepalive::{CREATE_NO_WINDOW, candidate_dirs, resolve_cli, system_dir};
use super::terminal::Job;
use super::{FetchError, ModelKind, Provider, ProviderUsage, WindowUsage};
use crate::model::Kind;
use crate::timeutil::parse_rfc3339;
use serde_json::Value;
use std::io::Read;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const AGY_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_OUTPUT_BYTES: u64 = 1024 * 1024;

fn classify_error_text(text: &str) -> FetchError {
    let lower = text.to_ascii_lowercase();
    if lower.contains("api key")
        || lower.contains("gemini_api_key")
        || lower.contains("not available when you sign in")
    {
        return FetchError::NoSubscription;
    }
    if lower.contains("expired") || lower.contains("re-auth") || lower.contains("reauth") {
        return FetchError::Expired;
    }
    if lower.contains("sign in")
        || lower.contains("not signed in")
        || lower.contains("not logged in")
        || lower.contains("unauthenticated")
        || lower.contains("agy login")
    {
        return FetchError::NoLogin;
    }
    if lower.contains("429") || lower.contains("rate limit") {
        return FetchError::RateLimited(None);
    }
    if lower.contains("dns")
        || lower.contains("no such host")
        || lower.contains("network")
        || lower.contains("connection refused")
        || lower.contains("timed out")
        || lower.contains("timeout")
        || lower.contains("offline")
    {
        return FetchError::Network("agy network error".into());
    }
    FetchError::BadResponse("agy usage failed".into())
}

fn bucket_used_pct(bucket: &Value) -> Option<f32> {
    let pct = if let Some(frac) = bucket["remaining_fraction"].as_f64() {
        (1.0 - frac) * 100.0
    } else if let Some(frac) = bucket["used_fraction"].as_f64() {
        frac * 100.0
    } else if let Some(rem) = bucket["remaining_percent"].as_f64() {
        100.0 - rem
    } else if let Some(used) = bucket["used_percent"].as_f64() {
        used
    } else {
        return None;
    };
    if !pct.is_finite() {
        return None;
    }
    Some((pct as f32).clamp(0.0, 100.0))
}

fn bucket_window(bucket: &Value) -> Option<WindowUsage> {
    let used_pct = bucket_used_pct(bucket)?;
    let resets_at = bucket["reset_time"]
        .as_str()
        .and_then(parse_rfc3339)
        .or_else(|| bucket["resets_at"].as_str().and_then(parse_rfc3339))
        .or_else(|| bucket["resets_at"].as_i64());
    Some(WindowUsage {
        used_pct,
        resets_at,
    })
}

fn bucket_is_five_hour(bucket: &Value) -> bool {
    bucket["window"]
        .as_str()
        .is_some_and(|w| w.eq_ignore_ascii_case("5h"))
        || bucket["id"]
            .as_str()
            .is_some_and(|id| id.to_ascii_lowercase().ends_with("-5h"))
}

fn bucket_is_weekly(bucket: &Value) -> bool {
    bucket["window"]
        .as_str()
        .is_some_and(|w| w.eq_ignore_ascii_case("weekly"))
        || bucket["id"]
            .as_str()
            .is_some_and(|id| id.to_ascii_lowercase().ends_with("-weekly"))
}

fn is_gemini_group(group: &Value) -> bool {
    group["name"]
        .as_str()
        .is_some_and(|n| n.to_ascii_lowercase().contains("gemini"))
        || group["buckets"].as_array().is_some_and(|buckets| {
            buckets.iter().any(|b| {
                b["id"]
                    .as_str()
                    .is_some_and(|id| id.to_ascii_lowercase().starts_with("gemini-"))
            })
        })
}

fn is_third_party_group(group: &Value) -> bool {
    group["buckets"].as_array().is_some_and(|buckets| {
        buckets.iter().any(|b| {
            b["id"]
                .as_str()
                .is_some_and(|id| id.to_ascii_lowercase().starts_with("3p-"))
        })
    }) || group["name"].as_str().is_some_and(|n| {
        let lower = n.to_ascii_lowercase();
        lower.contains("claude") || lower.contains("gpt")
    })
}

/// Parses the JSON emitted by `agy usage --json`.
pub fn parse_gemini_usage(v: &Value) -> Result<ProviderUsage, FetchError> {
    if let Some(status) = v["status"].as_str()
        && !status.eq_ignore_ascii_case("SUCCESS")
    {
        let msg = v["error"]
            .as_str()
            .or_else(|| v["message"].as_str())
            .or_else(|| v["response"].as_str())
            .unwrap_or_default();
        return Err(classify_error_text(msg));
    }

    let groups = v["command"]["data"]["groups"]
        .as_array()
        .or_else(|| v["groups"].as_array())
        .ok_or_else(|| FetchError::BadResponse("unexpected usage format".into()))?;

    let gemini_idx = groups
        .iter()
        .position(is_gemini_group)
        .or_else(|| (!groups.is_empty()).then_some(0));

    let mut usage = ProviderUsage::default();
    if let Some(idx) = gemini_idx
        && let Some(buckets) = groups[idx]["buckets"].as_array()
    {
        for bucket in buckets {
            if let Some(window) = bucket_window(bucket) {
                if bucket_is_five_hour(bucket) {
                    usage.five_hour = Some(window);
                } else if bucket_is_weekly(bucket) {
                    usage.weekly = Some(window);
                }
            }
        }
    }

    if let Some((_, group)) = groups
        .iter()
        .enumerate()
        .find(|(i, g)| Some(*i) != gemini_idx && is_third_party_group(g))
        && let Some(buckets) = group["buckets"].as_array()
    {
        let mut tp_five = None;
        let mut tp_week = None;
        for bucket in buckets {
            if let Some(window) = bucket_window(bucket) {
                if bucket_is_five_hour(bucket) {
                    tp_five = Some(window);
                } else if bucket_is_weekly(bucket) {
                    tp_week = Some(window);
                }
            }
        }
        if let Some(w) = tp_five {
            usage.weekly_by_model.push((ModelKind::ThirdPartyFive, w));
        }
        if let Some(w) = tp_week {
            usage.weekly_by_model.push((ModelKind::ThirdPartyWeek, w));
        }
    }

    if usage.five_hour.is_none() && usage.weekly.is_none() && usage.weekly_by_model.is_empty() {
        return Err(FetchError::BadResponse("unexpected usage format".into()));
    }
    Ok(usage)
}

fn parse_stdout_json(stdout: &str) -> Option<Value> {
    let trimmed = stdout.trim_start_matches('\u{feff}').trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Some(v);
    }
    if let Some(v) = trimmed
        .find('{')
        .and_then(|pos| serde_json::from_str::<Value>(&trimmed[pos..]).ok())
    {
        return Some(v);
    }
    // If a leading warning itself contained `{`, check the last single-line JSON payload.
    trimmed
        .lines()
        .rev()
        .map(str::trim)
        .filter(|line| line.starts_with('{'))
        .find_map(|line| serde_json::from_str::<Value>(line).ok())
}

fn read_bounded(mut reader: impl Read) -> String {
    let mut buf = Vec::new();
    let _ = reader.by_ref().take(MAX_OUTPUT_BYTES).read_to_end(&mut buf);
    String::from_utf8_lossy(&buf).into_owned()
}

/// Runs `agy usage --json` hidden from `cwd` inside a Job Object with a hard timeout.
pub fn run_agy_usage(
    cli: &Path,
    cwd: &Path,
    timeout: Duration,
) -> Result<ProviderUsage, FetchError> {
    let mut child = Command::new(cli)
        .args(["usage", "--json"])
        .current_dir(cwd)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|_| FetchError::Network("agy spawn failed".into()))?;
    let job = Job::assign(&child);

    let Some(stdout) = child.stdout.take() else {
        drop(job);
        let _ = child.kill();
        let _ = child.wait();
        return Err(FetchError::Network("agy stdout unavailable".into()));
    };
    let stderr = child.stderr.take();

    let (out_tx, out_rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = out_tx.send(read_bounded(stdout));
    });
    let (err_tx, err_rx) = mpsc::channel();
    if let Some(stderr) = stderr {
        std::thread::spawn(move || {
            let _ = err_tx.send(read_bounded(stderr));
        });
    } else {
        let _ = err_tx.send(String::new());
    }

    let deadline = Instant::now() + timeout;
    let Ok(stdout_text) = out_rx.recv_timeout(timeout) else {
        drop(job);
        let _ = child.kill();
        let _ = child.wait();
        return Err(FetchError::Network("agy timed out".into()));
    };

    let exited = loop {
        match child.try_wait() {
            Ok(Some(_)) => break true,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(25));
            }
            _ => break false,
        }
    };
    if exited {
        if let Some(job) = job {
            job.release();
        }
    } else {
        drop(job);
        let _ = child.kill();
        let _ = child.wait();
        return Err(FetchError::Network("agy timed out".into()));
    }

    if let Some(v) = parse_stdout_json(&stdout_text) {
        return parse_gemini_usage(&v);
    }
    let stderr_text = err_rx
        .recv_timeout(Duration::from_millis(200))
        .unwrap_or_default();
    let combined = format!("{stderr_text}\n{stdout_text}");
    Err(classify_error_text(&combined))
}

#[derive(Default)]
pub struct GeminiProvider {
    /// Fixed CLI path for tests; `None` resolves `agy` from known install dirs and `PATH`.
    pub cli: Option<PathBuf>,
}

impl GeminiProvider {
    fn resolve(&self) -> Option<PathBuf> {
        if let Some(cli) = &self.cli {
            return cli.is_file().then(|| cli.clone());
        }
        let dirs = candidate_dirs(Kind::Gemini, |k| std::env::var_os(k));
        resolve_cli("agy", &dirs, Path::is_file)
    }
}

impl Provider for GeminiProvider {
    fn fetch(&self) -> Result<ProviderUsage, FetchError> {
        let cli = self.resolve().ok_or(FetchError::NoLogin)?;
        let cwd =
            system_dir().ok_or_else(|| FetchError::Network("system dir unavailable".into()))?;
        run_agy_usage(&cli, &cwd, AGY_TIMEOUT)
    }

    fn has_login(&self) -> bool {
        self.resolve().is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const USAGE: &str = include_str!("../../tests/fixtures/gemini_usage.json");

    #[test]
    fn parses_fixture_windows_and_third_party_models() {
        let v: Value = serde_json::from_str(USAGE).unwrap();
        let u = parse_gemini_usage(&v).unwrap();
        let five = u.five_hour.expect("five_hour");
        assert!((five.used_pct - 28.0).abs() < 0.01, "{}", five.used_pct);
        assert_eq!(five.resets_at, parse_rfc3339("2026-12-24T05:07:44Z"));

        let week = u.weekly.expect("weekly");
        assert!((week.used_pct - 23.0).abs() < 0.01, "{}", week.used_pct);
        assert_eq!(week.resets_at, parse_rfc3339("2026-12-30T11:35:06Z"));

        assert_eq!(
            u.weekly_by_model,
            vec![
                (
                    ModelKind::ThirdPartyFive,
                    WindowUsage {
                        used_pct: 0.0,
                        resets_at: None,
                    }
                ),
                (
                    ModelKind::ThirdPartyWeek,
                    WindowUsage {
                        used_pct: 0.0,
                        resets_at: None,
                    }
                ),
            ]
        );
    }

    #[test]
    fn clamps_percentages_and_handles_missing_third_party() {
        let v = json!({
            "status": "SUCCESS",
            "command": {
                "data": {
                    "groups": [{
                        "name": "Gemini Models",
                        "buckets": [
                            {"id": "gemini-5h", "window": "5h", "remaining_fraction": -0.2},
                            {"id": "gemini-weekly", "window": "weekly", "remaining_fraction": 1.5}
                        ]
                    }]
                }
            }
        });
        let u = parse_gemini_usage(&v).unwrap();
        assert_eq!(u.five_hour.unwrap().used_pct, 100.0);
        assert_eq!(u.weekly.unwrap().used_pct, 0.0);
        assert!(u.weekly_by_model.is_empty());
    }

    #[test]
    fn error_status_maps_to_expected_fetch_error() {
        let no_login = json!({"status": "ERROR", "response": "Not signed in. Run agy login."});
        assert_eq!(parse_gemini_usage(&no_login), Err(FetchError::NoLogin));

        let api_key = json!({
            "status": "ERROR",
            "error": "Not available when you sign in with a Gemini API key"
        });
        assert_eq!(
            parse_gemini_usage(&api_key),
            Err(FetchError::NoSubscription)
        );

        let expired = json!({"status": "ERROR", "message": "Session expired"});
        assert_eq!(parse_gemini_usage(&expired), Err(FetchError::Expired));
    }

    #[test]
    fn garbage_json_is_bad_response() {
        assert!(matches!(
            parse_gemini_usage(&json!({"x": 1})),
            Err(FetchError::BadResponse(_))
        ));
    }

    #[test]
    fn parse_stdout_skips_leading_warning_lines() {
        let raw = format!("Warning: something\n{USAGE}");
        let v = parse_stdout_json(&raw).expect("multiline json after warning");
        let u = parse_gemini_usage(&v).unwrap();
        assert!(u.five_hour.is_some());

        let one_line = concat!(
            "Warning: {ignored}\n",
            r#"{"status":"SUCCESS","groups":[{"name":"Gemini","buckets":[{"window":"5h","remaining_fraction":0.5}]}]}"#,
            "\n"
        );
        let v = parse_stdout_json(one_line).expect("json line");
        let u = parse_gemini_usage(&v).unwrap();
        assert_eq!(u.five_hour.unwrap().used_pct, 50.0);
    }

    #[test]
    fn missing_cli_reports_no_login() {
        let p = GeminiProvider {
            cli: Some(std::env::temp_dir().join("cct-no-such-agy.exe")),
        };
        assert!(!p.has_login());
        assert_eq!(p.fetch().unwrap_err(), FetchError::NoLogin);
    }

    #[test]
    #[ignore = "runs the locally installed Antigravity CLI"]
    fn live_gemini() {
        let p = GeminiProvider::default();
        let u = p.fetch().expect("live agy usage");
        assert!(u.five_hour.is_some() || u.weekly.is_some());
    }
}
