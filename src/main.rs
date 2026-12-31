use rusqlite::{params, Connection};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, VecDeque};
use std::error::Error;
use std::fs::File;
use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;

type AnyError = Box<dyn Error>;
type Outcome<T> = Result<T, AnyError>;
const WINDOW: i64 = 300;
const THRESHOLD: usize = 5;
const MAX_FILE_BYTES: u64 = 32 * 1024 * 1024;
const MAX_EVENTS: usize = 100_000;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    timestamp: i64,
    source: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    event_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    user: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ip: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    old_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    new_sha256: Option<String>,
}
fn invalid(message: impl Into<String>) -> AnyError {
    io::Error::new(io::ErrorKind::InvalidData, message.into()).into()
}
fn valid_string(value: &str, cap: usize) -> bool {
    !value.trim().is_empty() && value.len() <= cap && !value.contains('\0')
}
impl Event {
    fn validate(&self) -> Outcome<()> {
        if self.timestamp < 0 || !valid_string(&self.source, 256) {
            return Err(invalid("invalid timestamp or source"));
        }
        if !matches!(
            self.kind.as_str(),
            "login_failure" | "login_success" | "file_added" | "file_modified"
                | "file_deleted" | "privileged_role_granted"
        ) {
            return Err(invalid("unsupported event type"));
        }
        for (value, cap) in [
            (&self.event_id, 256), (&self.user, 256), (&self.ip, 64), (&self.path, 4096)
        ] {
            if let Some(s) = value {
                if !valid_string(s, cap) {
                    return Err(invalid("invalid optional field"));
                }
            }
        }
        if let Some(ip) = &self.ip {
            ip.parse::<std::net::IpAddr>()
                .map_err(|_| invalid("invalid IP address"))?;
        }
        if self.kind.starts_with("login_") && (self.user.is_none() || self.ip.is_none()) {
            return Err(invalid("login requires user and ip"));
        }
        if self.kind.starts_with("file_") && self.path.is_none() {
            return Err(invalid("file event requires path"));
        }
        if self.kind == "privileged_role_granted" && self.user.is_none() {
            return Err(invalid("role event requires user"));
        }
        for hash in [&self.old_sha256, &self.new_sha256].into_iter().flatten() {
            if hash.len() != 64 || !hash.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(invalid("invalid SHA-256"));
            }
        }
        Ok(())
    }
}

#[derive(Clone)]
struct Stored {
    id: String,
    event: Event,
}
fn parse_line(line: &str) -> Outcome<Stored> {
    if line.len() > 32 * 1024 {
        return Err(invalid("event line too long"));
    }
    let event: Event = serde_json::from_str(line)?;
    event.validate()?;
    let canonical = serde_json::to_vec(&event)?;
    let id = format!("{:x}", Sha256::digest(canonical));
    Ok(Stored { id, event })
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
struct Alert {
    id: String,
    event_id: String,
    timestamp: i64,
    source: String,
    rule: String,
    severity: String,
    evidence: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    mitre_candidate: Option<String>,
}
fn alert(s: &Stored, rule: &str, severity: &str, evidence: String, mitre: Option<&str>) -> Alert {
    Alert {
        id: format!("{}:{}", rule, s.id),
        event_id: s.id.clone(),
        timestamp: s.event.timestamp,
        source: s.event.source.clone(),
        rule: rule.into(),
        severity: severity.into(),
        evidence,
        mitre_candidate: mitre.map(str::to_owned),
    }
}
fn detect(events: &mut [Stored]) -> Vec<Alert> {
    events.sort_by(|a, b| (a.event.timestamp, &a.id).cmp(&(b.event.timestamp, &b.id)));
    let mut alerts = Vec::new();
    let mut failures: HashMap<(String, String, String), VecDeque<i64>> = HashMap::new();
    for s in events.iter() {
        let e = &s.event;
        match e.kind.as_str() {
            "login_failure" | "login_success" => {
                if let (Some(user), Some(ip)) = (&e.user, &e.ip) {
                    let key = (e.source.clone(), user.clone(), ip.clone());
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

fn initialize(conn: &Connection) -> Outcome<()> {
    conn.execute_batch(
        "PRAGMA foreign_keys=ON;
         CREATE TABLE IF NOT EXISTS events (
             id TEXT PRIMARY KEY, ts INTEGER NOT NULL, payload TEXT NOT NULL
         );
         CREATE INDEX IF NOT EXISTS idx_events_ts ON events(ts, id);
         CREATE TABLE IF NOT EXISTS alerts (
             id TEXT PRIMARY KEY, event_id TEXT NOT NULL REFERENCES events(id),
             ts INTEGER NOT NULL, payload TEXT NOT NULL
         );"
    )?;
    Ok(())
}
fn ingest(conn: &mut Connection, input: &[Stored]) -> Outcome<(usize, usize)> {
    let tx = conn.transaction()?;
    let mut inserted = 0;
    for s in input {
        inserted += tx.execute(
            "INSERT OR IGNORE INTO events(id, ts, payload) VALUES(?1, ?2, ?3)",
            params![s.id, s.event.timestamp, serde_json::to_string(&s.event)?],
        )?;
    }
    let count: i64 = tx.query_row("SELECT COUNT(*) FROM events", [], |r| r.get(0))?;
    if count > MAX_EVENTS as i64 {
        return Err(invalid("database event limit exceeded"));
    }
    let mut events = Vec::new();
    {
        let mut stmt = tx.prepare("SELECT id, payload FROM events ORDER BY ts, id")?;
        let rows = stmt.query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?)))?;
        for row in rows {
            let (id, payload) = row?;
            let event: Event = serde_json::from_str(&payload)?;
            event.validate()?;
            events.push(Stored { id, event });
        }
    }
    let alerts = detect(&mut events);
    tx.execute("DELETE FROM alerts", [])?;
    for a in &alerts {
        tx.execute(
            "INSERT INTO alerts(id, event_id, ts, payload) VALUES(?1, ?2, ?3, ?4)",
            params![a.id, a.event_id, a.timestamp, serde_json::to_string(a)?],
        )?;
    }
    tx.commit()?;
    Ok((inserted, alerts.len()))
}
fn load(path: &Path) -> Outcome<Vec<Stored>> {
    let file = File::open(path)?;
    if file.metadata()?.len() > MAX_FILE_BYTES {
        return Err(invalid("input exceeds 32 MiB"));
    }
    let mut reader = BufReader::new(file);
    let mut result = Vec::new();
    let mut bytes_read = 0u64;
    let mut line = String::new();
    let mut number = 0;
    loop {
        line.clear();
        let n = reader.read_line(&mut line)?;
        if n == 0 { break; }
        bytes_read += n as u64;
        number += 1;
        if bytes_read > MAX_FILE_BYTES || result.len() >= MAX_EVENTS {
            return Err(invalid("input limit exceeded"));
        }
        if line.trim().is_empty() { continue; }
        result.push(parse_line(line.trim()).map_err(|e| invalid(format!("line {number}: {e}")))?);
    }
    Ok(result)
}
fn run() -> Outcome<()> {
    let args: Vec<_> = std::env::args().collect();
    match args.as_slice() {
        [_, command, db, input] if command == "ingest" => {
            let events = load(Path::new(input))?;
            let mut conn = Connection::open(db)?;
            initialize(&conn)?;
            let (inserted, alerts) = ingest(&mut conn, &events)?;
            println!("Inserted {inserted} new events; {alerts} current alerts.");
        }
        [_, command, db] if command == "alerts" => {
            let conn = Connection::open_with_flags(db, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let mut stmt = conn.prepare("SELECT payload FROM alerts ORDER BY ts, id")?;
            let rows = stmt.query_map([], |r| r.get::<_, String>(0))?;
            let mut out = io::stdout().lock();
            for row in rows { writeln!(out, "{}", row?)?; }
        }
        _ => return Err(invalid("usage: detection-engine ingest DB INPUT.jsonl | alerts DB")),
    }
    Ok(())
}
fn main() {
    if let Err(e) = run() {
        eprintln!("error: {e}");
        std::process::exit(2);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn auth(ts: i64, kind: &str, user: &str) -> Stored {
        parse_line(&serde_json::json!({
            "timestamp": ts, "source": "lab", "type": kind,
            "user": user, "ip": "192.0.2.5"
        }).to_string()).unwrap()
    }
    #[test]
    fn correlation_and_ordering() {
        let mut events: Vec<_> = (1..=5).map(|t| auth(t, "login_failure", "alice")).collect();
        events.push(auth(6, "login_success", "alice"));
        events.reverse();
        let alerts = detect(&mut events);
        assert_eq!(alerts.iter().map(|a| a.rule.as_str()).collect::<Vec<_>>(), vec!["AUTH-001", "AUTH-002"]);
    }
    #[test]
    fn isolates_users_and_expires_window() {
        let mut events: Vec<_> = (1..=4).map(|t| auth(t, "login_failure", "alice")).collect();
        events.push(auth(5, "login_failure", "bob"));
        events.push(auth(400, "login_failure", "alice"));
        assert!(detect(&mut events).is_empty());
    }
    #[test]
    fn validates_input_and_hashes() {
        assert!(parse_line(r#"{"timestamp":-1,"source":"lab","type":"login_failure"}"#).is_err());
        assert!(parse_line(r#"{"timestamp":1,"source":"lab","type":"login_failure","ip":"wrong","user":"u"}"#).is_err());
        assert!(parse_line(r#"{"timestamp":1,"source":"lab","type":"file_modified","path":"x","old_sha256":"bad"}"#).is_err());
    }
    #[test]
    fn persists_deduplicates_and_recomputes() {
        let mut db = Connection::open_in_memory().unwrap();
        initialize(&db).unwrap();
        let events: Vec<_> = (1..=5).map(|t| auth(t, "login_failure", "alice")).collect();
        assert_eq!(ingest(&mut db, &events).unwrap(), (5, 1));
        assert_eq!(ingest(&mut db, &events).unwrap(), (0, 1));
        assert_eq!(ingest(&mut db, &[auth(6, "login_success", "alice")]).unwrap(), (1, 2));
        let count: i64 = db.query_row("SELECT COUNT(*) FROM alerts", [], |r| r.get(0)).unwrap();
        assert_eq!(count, 2);
    }
    #[test]
    fn file_and_role_signals() {
        let mut events = vec![
            parse_line(r#"{"timestamp":1,"source":"lab","type":"file_modified","path":"config.txt"}"#).unwrap(),
            parse_line(r#"{"timestamp":2,"source":"lab","type":"privileged_role_granted","user":"alice"}"#).unwrap(),
        ];
        assert_eq!(detect(&mut events).iter().map(|a| a.rule.as_str()).collect::<Vec<_>>(), vec!["FIM-001", "IAM-001"]);
    }
}
