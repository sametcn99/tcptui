//! Compare a baseline with sampled peer sockets. No traffic capture or network lookups.
use crate::model::{ConnectionRow, RowChange, RowId};
use anyhow::{Result, ensure};
use chrono::{DateTime, Local};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::{BufReader, Write};
use std::net::SocketAddr;
use std::path::Path;
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(60);
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
pub struct Target {
    pub application: String,
    pub protocol: String,
    pub remote: SocketAddr,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Entry {
    #[serde(flatten)]
    pub target: Target,
    pub first_seen: String,
    pub last_seen: String,
    pub connections: u64,
    pub new_target: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Report {
    version: u8,
    pub started_at: String,
    pub seconds: u64,
    pub samples: u64,
    pub entries: Vec<Entry>,
}

#[derive(Debug)]
pub struct Session {
    start: Instant,
    started_at: String,
    previous: HashSet<RowId>,
    entries: BTreeMap<Target, Entry>,
    samples: u64,
    cache: [std::sync::OnceLock<Vec<String>>; 2],
    pub all: bool,
    pub offset: usize,
    pub notice: String,
}

impl Session {
    pub fn start(rows: &[ConnectionRow]) -> Self {
        let mut session = Self {
            start: Instant::now(),
            started_at: Local::now().to_rfc3339(),
            previous: HashSet::new(),
            entries: BTreeMap::new(),
            samples: 0,
            cache: Default::default(),
            all: false,
            offset: 0,
            notice: String::new(),
        };
        session.observe(rows, Local::now());
        session
    }
    pub fn complete(&self) -> bool {
        self.start.elapsed() >= WINDOW
    }
    pub fn seconds(&self) -> u64 {
        self.start.elapsed().min(WINDOW).as_secs()
    }
    pub fn observe(&mut self, rows: &[ConnectionRow], time: DateTime<Local>) {
        if self.complete() {
            return;
        }
        let stamp = time.to_rfc3339();
        let mut current = HashSet::new();
        for row in rows {
            let Some(remote) = row.id.remote else {
                continue;
            };
            if row.change == RowChange::Deleted
                || remote.ip().is_unspecified()
                || remote.port() == 0
                || !current.insert(row.id.clone())
            {
                continue;
            }
            let target = Target {
                application: row
                    .process_name
                    .clone()
                    .unwrap_or_else(|| format!("pid:{}", row.pid)),
                protocol: row.protocol.to_string(),
                remote,
            };
            let entry = self.entries.entry(target.clone()).or_insert_with(|| Entry {
                target,
                first_seen: stamp.clone(),
                last_seen: stamp.clone(),
                connections: 0,
                new_target: self.samples != 0,
            });
            entry.last_seen.clone_from(&stamp);
            if entry.connections == 0 || !self.previous.contains(&row.id) {
                entry.connections += 1;
            }
        }
        self.previous = current;
        self.samples += 1;
        self.cache = Default::default();
    }
    pub fn report(&self) -> Report {
        Report {
            version: 1,
            started_at: self.started_at.clone(),
            seconds: self.seconds(),
            samples: self.samples,
            entries: self.entries.values().cloned().collect(),
        }
    }
    pub fn lines(&self) -> &[String] {
        self.cache[usize::from(self.all)]
            .get_or_init(|| render(self.entries.values().filter(|e| self.all || e.new_target)))
    }
    pub fn save(&mut self) {
        let name = format!(
            "tcptui-session-{}.json",
            Local::now().format("%Y%m%d-%H%M%S-%3f")
        );
        self.notice = match self.report().write_new(Path::new(&name)) {
            Ok(()) => format!("Saved {name}"),
            Err(e) => format!("Save failed: {e}"),
        };
    }
}

fn safe(s: &str) -> String {
    s.chars().filter(|c| !c.is_control()).collect()
}
fn clock(s: &str) -> String {
    DateTime::parse_from_rfc3339(s)
        .map(|t| t.format("%H:%M:%S").to_string())
        .unwrap_or_else(|_| "--:--:--".into())
}

fn render<'a>(entries: impl Iterator<Item = &'a Entry>) -> Vec<String> {
    let mut groups: BTreeMap<&str, Vec<&Entry>> = BTreeMap::new();
    for e in entries {
        groups.entry(&e.target.application).or_default().push(e);
    }
    let mut output = Vec::new();
    if groups.is_empty() {
        output.push("No matching destinations observed.".into());
    }
    for (name, mut group) in groups {
        let count = group
            .iter()
            .fold(0u64, |n, e| n.saturating_add(e.connections));
        output.push(format!(
            "{}  ·  {} targets  ·  {count} connections",
            safe(name),
            group.len()
        ));
        group.sort_by_key(|e| &e.first_seen);
        for e in group {
            output.push(format!(
                " {} {} – {}  {}  {}  ×{}",
                if e.new_target { "+" } else { " " },
                clock(&e.first_seen),
                clock(&e.last_seen),
                safe(&e.target.protocol),
                e.target.remote,
                e.connections
            ));
        }
    }
    output
}

impl Report {
    fn write_new(&self, path: &Path) -> Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let data = serde_json::to_vec_pretty(self)?;
        let mut file = opts.open(path)?;
        file.write_all(&data)?;
        file.flush()?;
        Ok(())
    }
    pub fn load(path: &Path) -> Result<Self> {
        let report: Self = serde_json::from_reader(BufReader::new(File::open(path)?))?;
        ensure!(report.version == 1, "unsupported session version");
        Ok(report)
    }
    pub fn history(&self) -> String {
        format!(
            "{} · {}s · {} samples\n{}",
            safe(&self.started_at),
            self.seconds,
            self.samples,
            render(self.entries.iter()).join("\n")
        )
    }
    pub fn compare(&self, newer: &Report) -> Vec<Difference> {
        let mut diff = BTreeMap::new();
        for (items, before) in [(&self.entries, true), (&newer.entries, false)] {
            for e in items {
                let row = diff.entry(&e.target).or_insert_with(|| Difference {
                    target: e.target.clone(),
                    before: 0,
                    after: 0,
                });
                if before {
                    row.before = e.connections
                } else {
                    row.after = e.connections
                }
            }
        }
        diff.into_values().collect()
    }
}

#[derive(Serialize)]
pub struct Difference {
    #[serde(flatten)]
    target: Target,
    before: u64,
    after: u64,
}

pub fn inspect(path: &str, compare: Option<&str>, json: bool) -> Result<()> {
    let report = Report::load(Path::new(path))?;
    if let Some(other) = compare {
        let newer = Report::load(Path::new(other))?;
        let rows = report.compare(&newer);
        if json {
            println!("{}", serde_json::to_string_pretty(&rows)?);
        } else {
            println!("Change  Application  Protocol  Remote  Connections (before → after)");
            for d in rows {
                let kind = if d.before == 0 {
                    "NEW"
                } else if d.after == 0 {
                    "GONE"
                } else if d.before != d.after {
                    "CHANGED"
                } else {
                    "SAME"
                };
                println!(
                    "{kind:7} {}  {}  {}  {} → {}",
                    safe(&d.target.application),
                    safe(&d.target.protocol),
                    d.target.remote,
                    d.before,
                    d.after
                );
            }
        }
    } else if json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("{}", report.history());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Protocol;
    fn socket(app: &str, port: u16) -> ConnectionRow {
        let mut row = ConnectionRow::new(
            Protocol::Tcp,
            "127.0.0.1".parse().unwrap(),
            port,
            Some("192.0.2.1".parse().unwrap()),
            Some(443),
            Some(netstat2::TcpState::Established),
            42,
        );
        row.process_name = Some(app.into());
        row
    }
    #[test]
    fn baseline_peers_and_ghosts_are_not_new_connections() {
        let a = socket("app", 4000);
        let b = socket("browser", 4001);
        let mut ghost = b.clone();
        ghost.change = RowChange::Deleted;
        let mut s = Session::start(&[a.clone(), ghost]);
        assert_eq!(s.report().entries.len(), 1);
        let rows = [a.clone(), socket("app", 4002), b.clone(), b.clone()];
        for _ in 0..3 {
            s.observe(&rows, Local::now());
        }
        let report = s.report();
        assert_eq!(report.entries.len(), 2);
        assert_eq!(report.entries[0].connections, 2);
        assert!(!report.entries[0].new_target);
        assert_eq!(report.entries[1].connections, 1);
        assert!(report.entries[1].new_target);
        assert!(s.lines()[0].starts_with("browser"));
        s.observe(&[a], Local::now());
        s.observe(&[b], Local::now());
        assert_eq!(s.report().entries[1].connections, 2);
        s.start -= WINDOW;
        s.observe(&[socket("late", 4003)], Local::now());
        assert_eq!(s.seconds(), 60);
        assert_eq!(s.report().entries.len(), 2);
        assert_eq!(s.report().samples, 6);
    }
    #[test]
    fn saved_history_and_comparison_are_stable() {
        let first = Session::start(&[socket("gone", 1), socket("both", 2)]).report();
        let second =
            Session::start(&[socket("new", 1), socket("both", 2), socket("both", 3)]).report();
        let path = std::env::temp_dir().join(format!(
            "tcptui-roundtrip-{}-{}.json",
            std::process::id(),
            Local::now().timestamp_micros()
        ));
        first.write_new(&path).unwrap();
        assert!(second.write_new(&path).is_err());
        let loaded = Report::load(&path).unwrap();
        std::fs::remove_file(path).unwrap();
        assert!(loaded.history().contains("192.0.2.1:443"));
        assert_eq!(
            loaded
                .compare(&second)
                .iter()
                .map(|d| (d.before, d.after))
                .collect::<Vec<_>>(),
            vec![(1, 2), (1, 0), (0, 1)]
        );
    }
    #[test]
    fn offline_args() {
        let args = ["--session=old.json", "--compare", "new.json", "--json"].map(String::from);
        let opts = crate::args::parse(&args).unwrap().0;
        assert_eq!(opts.compare.as_deref(), Some("new.json"));
        assert!(opts.json);
        assert!(crate::args::parse(&args[1..]).is_err());
    }
}
