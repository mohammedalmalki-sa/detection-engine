//! Lab correlation rules; signals are hypotheses, not proof of compromise.
use super::{alert, Alert, Stored};
use std::collections::{HashMap, VecDeque};

const WINDOW: i64 = 300;
const THRESHOLD: usize = 5;

pub(super) fn detect(events: &mut [Stored]) -> Vec<Alert> {
    events.sort_by(|a, b| (a.event.timestamp, &a.id).cmp(&(b.event.timestamp, &b.id)));
    let mut alerts = Vec::new();
    let mut failures: HashMap<(String, String, String), VecDeque<i64>> = HashMap::new();
    for s in events.iter() {
        let e = &s.event;
        match e.kind.as_str() {
            "login_failure" | "login_success" => {
                if let (Some(user), Some(ip)) = (&e.user, &e.ip) {
                    // IPv6 addresses have multiple equivalent textual representations.
                    // Validation already checks IP syntax; use the canonical value for grouping.
                    let Ok(canonical_ip) = ip.parse::<std::net::IpAddr>() else { continue };
                    let key = (e.source.clone(), user.clone(), canonical_ip.to_string());
                    let queue = failures.entry(key).or_default();
                    while queue.front().is_some_and(|ts| e.timestamp.saturating_sub(*ts) > WINDOW) {
                        queue.pop_front();
                    }
                    if e.kind == "login_failure" {
                        queue.push_back(e.timestamp);
                        if queue.len() == THRESHOLD {
                            alerts.push(alert(s, "AUTH-001", "medium",
                                format!("{THRESHOLD} failed logins in {WINDOW}s for {user} from {ip}"),
                                Some("T1110")));
                        }
                    } else {
                        if queue.len() >= THRESHOLD {
                            alerts.push(alert(s, "AUTH-002", "high",
                                format!("Successful login after {} failures for {user} from {ip}", queue.len()),
                                Some("T1078")));
                        }
                        queue.clear();
                    }
                }
            }
            "file_modified" | "file_deleted" => alerts.push(alert(
                s, "FIM-001", "medium",
                format!("{}: {}", e.kind, e.path.as_deref().unwrap_or("unknown")),
                None,
            )),
            "privileged_role_granted" => alerts.push(alert(
                s, "IAM-001", "medium",
                format!("Privileged role grant for {}", e.user.as_deref().unwrap_or("unknown")),
                None,
            )),
            _ => {}
        }
    }
    alerts
}

