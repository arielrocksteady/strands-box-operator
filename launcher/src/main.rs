//! Runs one box through the Strands Box library, reloads its policy when the mounted policy file
//! changes, and serves the box's own records to the operator.

use std::collections::VecDeque;
use std::ffi::OsString;
use std::fs;
use std::io::{self, BufRead as _, BufReader, Read as _, Seek as _, SeekFrom, Write as _};
use std::net::{TcpListener, TcpStream};
use std::os::unix::fs::DirBuilderExt as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const CONFIG_FILE: &str = "box.toml";
const POLICY_FILE: &str = "policy.dw";
const COMMAND_FILE: &str = "command.json";
const RECORDS_KEPT: u64 = 256 * 1024;
const CONTROL_SCOPE: &str = "strands-box.control";
const OPERATION_KEY: &str = "strands.box.control.operation";
const WATCH_INTERVAL: Duration = Duration::from_secs(1);
const POLL_INTERVAL: Duration = Duration::from_millis(100);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

/// The policy text that the box refused last, until it accepts another. The box's refusal record
/// does not name the text, and the operator must know which file was refused.
static REFUSED: Mutex<Option<String>> = Mutex::new(None);

fn set_refused(text: Option<String>) {
    if let Ok(mut refused) = REFUSED.lock() {
        *refused = text;
    }
}

struct Arguments {
    config_dir: PathBuf,
    work_dir: PathBuf,
    records: PathBuf,
    listen: String,
}

fn arguments() -> Result<Arguments, String> {
    let mut values = std::collections::HashMap::new();
    let mut given = std::env::args().skip(1);
    while let Some(flag) = given.next() {
        let name = flag
            .strip_prefix("--")
            .ok_or_else(|| format!("unexpected argument {flag}"))?
            .to_string();
        let value = given.next().ok_or_else(|| format!("--{name} needs a value"))?;
        values.insert(name, value);
    }
    let mut take = |name: &str| values.remove(name).ok_or_else(|| format!("--{name} is required"));
    let parsed = Arguments {
        config_dir: take("config-dir")?.into(),
        work_dir: take("work-dir")?.into(),
        records: take("records")?.into(),
        listen: take("listen")?,
    };
    match values.keys().next() {
        Some(unknown) => Err(format!("unknown flag --{unknown}")),
        None => Ok(parsed),
    }
}

fn write_atomically(target: &Path, text: &str) -> io::Result<()> {
    let staged = target.with_extension("staged");
    fs::write(&staged, text)?;
    fs::rename(&staged, target)
}

/// The arguments of `command.json`. A missing file means none.
fn command(config_dir: &Path) -> Result<Vec<String>, String> {
    let path = config_dir.join(COMMAND_FILE);
    let text = match fs::read_to_string(&path) {
        Ok(text) => text,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(format!("{}: {error}", path.display())),
    };
    serde_json::from_str(&text).map_err(|error| format!("{} is not a JSON array of strings: {error}", path.display()))
}

/// Box requires `[agent].command`. When the configuration has none, `command.json` is the whole
/// command and goes there. When it has one, `command.json` holds the arguments that follow it.
fn configuration(text: &str, command: Vec<String>) -> Result<(String, Vec<OsString>), String> {
    let mut document: toml_edit::DocumentMut = text.parse().map_err(|error| format!("{CONFIG_FILE}: {error}"))?;
    let configured = document.get("agent").and_then(|agent| agent.get("command")).is_some();
    if configured || command.is_empty() {
        return Ok((text.to_string(), command.into_iter().map(OsString::from).collect()));
    }
    let agent = document
        .entry("agent")
        .or_insert(toml_edit::Item::Table(toml_edit::Table::new()));
    agent["command"] = toml_edit::value(command.into_iter().collect::<toml_edit::Array>());
    Ok((document.to_string(), Vec::new()))
}

/// Follows the mounted policy file. Box keeps the last policy it accepted when it refuses a new one.
fn watch_policy(config_dir: &Path, work_dir: &Path, started_with: String, stop: &AtomicBool) {
    let mounted = config_dir.join(POLICY_FILE);
    let live = work_dir.join(POLICY_FILE);
    let mut accepted = started_with;
    let mut refused: Option<String> = None;
    while !stop.load(Ordering::Relaxed) {
        std::thread::sleep(WATCH_INTERVAL);
        let Ok(text) = fs::read_to_string(&mounted) else {
            continue;
        };
        if text == accepted || refused.as_deref() == Some(text.as_str()) {
            continue;
        }
        if let Err(error) = write_atomically(&live, &text) {
            eprintln!("box-launcher: cannot write {}: {error}", live.display());
            continue;
        }
        let source = strands_box::Policy {
            origin: live.clone(),
            text: text.clone(),
        };
        match strands_box::reload(&[source]) {
            Ok(()) => {
                eprintln!("box-launcher: the box loaded the new policy");
                accepted = text;
                refused = None;
                set_refused(None);
            }
            // The box is still opening: the same text is tried again on the next pass.
            Err(error) if error.is_not_running() => {}
            Err(error) => {
                eprintln!("box-launcher: the box refused the new policy and keeps the old one: {error}");
                if let Err(error) = write_atomically(&live, &accepted) {
                    eprintln!("box-launcher: cannot restore {}: {error}", live.display());
                }
                set_refused(Some(text.clone()));
                refused = Some(text);
            }
        }
    }
}

/// What the box wrote about itself: whether this process's workload runs, read from the records the box
/// wrote after the launcher started, and the control records of every run.
///
/// The box writes one record for each decision of the policy, so the control records are a small part of
/// the file. They are kept apart: the end of the file alone loses them after a few minutes of work.
struct Readiness {
    records: PathBuf,
    position: u64,
    partial: Vec<u8>,
    running: bool,
    control: VecDeque<Vec<u8>>,
    control_bytes: usize,
}

impl Readiness {
    fn new(records: PathBuf) -> Self {
        let mut readiness = Self {
            records,
            position: 0,
            partial: Vec::new(),
            running: false,
            control: VecDeque::new(),
            control_bytes: 0,
        };
        // A run before this process says nothing about this workload, but its records are still read.
        if let Ok(file) = fs::File::open(&readiness.records) {
            let mut lines = BufReader::new(file);
            let mut line = Vec::new();
            while let Ok(read) = lines.read_until(b'\n', &mut line) {
                if read == 0 || line.last() != Some(&b'\n') {
                    break;
                }
                readiness.position += read as u64;
                readiness.keep(&line);
                line.clear();
            }
        }
        readiness
    }

    /// Keeps a line that holds a control record, and drops the oldest ones over `RECORDS_KEPT` bytes.
    fn keep(&mut self, line: &[u8]) {
        if !mentions_control(line) {
            return;
        }
        self.control_bytes += line.len();
        self.control.push_back(line.to_vec());
        while self.control_bytes > RECORDS_KEPT as usize && self.control.len() > 1 {
            if let Some(dropped) = self.control.pop_front() {
                self.control_bytes -= dropped.len();
            }
        }
    }

    /// The lines of the records file that hold a control record, oldest first.
    fn control_records(&mut self) -> Vec<u8> {
        self.running();
        self.control.iter().flatten().copied().collect()
    }

    fn running(&mut self) -> bool {
        let Ok(mut file) = fs::File::open(&self.records) else {
            return false;
        };
        let length = file.metadata().map(|found| found.len()).unwrap_or(0);
        if length < self.position {
            self.position = 0;
            self.partial.clear();
            self.control.clear();
            self.control_bytes = 0;
        }
        if file.seek(SeekFrom::Start(self.position)).is_err() {
            return self.running;
        }
        let mut fresh = Vec::new();
        if file.read_to_end(&mut fresh).is_err() {
            return self.running;
        }
        self.position += fresh.len() as u64;
        self.partial.extend_from_slice(&fresh);
        while let Some(end) = self.partial.iter().position(|byte| *byte == b'\n') {
            let line: Vec<u8> = self.partial.drain(..=end).collect();
            self.keep(&line);
            for operation in control_operations(&line) {
                match operation.as_str() {
                    "workload_started" => self.running = true,
                    "box_started" | "box_stopped" => self.running = false,
                    _ => {}
                }
            }
        }
        self.running
    }
}

fn mentions_control(line: &[u8]) -> bool {
    line.windows(CONTROL_SCOPE.len()).any(|window| window == CONTROL_SCOPE.as_bytes())
}

fn control_operations(line: &[u8]) -> Vec<String> {
    let mut operations = Vec::new();
    if !mentions_control(line) {
        return operations;
    }
    let Ok(document) = serde_json::from_slice::<serde_json::Value>(line) else {
        return operations;
    };
    let lists = |value: &serde_json::Value, key: &str| -> Vec<serde_json::Value> {
        value.get(key).and_then(|found| found.as_array()).cloned().unwrap_or_default()
    };
    for resource in lists(&document, "resourceLogs") {
        for scope in lists(&resource, "scopeLogs") {
            if scope.pointer("/scope/name").and_then(|name| name.as_str()) != Some(CONTROL_SCOPE) {
                continue;
            }
            for record in lists(&scope, "logRecords") {
                for attribute in lists(&record, "attributes") {
                    if attribute.get("key").and_then(|key| key.as_str()) == Some(OPERATION_KEY)
                        && let Some(value) = attribute.pointer("/value/stringValue").and_then(|value| value.as_str())
                    {
                        operations.push(value.to_string());
                    }
                }
            }
        }
    }
    operations
}

fn respond(stream: &mut TcpStream, status: &str, content_type: &str, body: &[u8]) -> io::Result<()> {
    write!(
        stream,
        "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    stream.write_all(body)
}

fn answer(mut stream: TcpStream, readiness: &Mutex<Readiness>) -> io::Result<()> {
    stream.set_nonblocking(false)?;
    stream.set_read_timeout(Some(REQUEST_TIMEOUT))?;
    stream.set_write_timeout(Some(REQUEST_TIMEOUT))?;
    let mut request = String::new();
    BufReader::new(stream.try_clone()?).take(8192).read_line(&mut request)?;
    let mut parts = request.split_whitespace();
    let (method, path) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
    let path = path.split('?').next().unwrap_or("");
    match (method, path) {
        ("GET", "/healthz") => respond(&mut stream, "200 OK", "text/plain", b"ok\n"),
        ("GET", "/ready") => {
            let running = readiness
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .running();
            if running {
                respond(&mut stream, "200 OK", "text/plain", b"ready\n")
            } else {
                respond(&mut stream, "503 Service Unavailable", "text/plain", b"the workload does not run\n")
            }
        }
        ("GET", "/refused") => {
            let text = REFUSED.lock().ok().and_then(|refused| refused.clone());
            match text {
                Some(text) => respond(&mut stream, "200 OK", "text/plain; charset=utf-8", text.as_bytes()),
                None => respond(&mut stream, "204 No Content", "text/plain", b""),
            }
        }
        ("GET", "/records") => {
            let records = readiness
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .control_records();
            respond(&mut stream, "200 OK", "application/x-ndjson", &records)
        }
        _ => respond(&mut stream, "404 Not Found", "text/plain", b"not found\n"),
    }
}

fn serve(listener: &TcpListener, readiness: &Mutex<Readiness>, stop: &AtomicBool) {
    while !stop.load(Ordering::Relaxed) {
        match listener.accept() {
            Ok((stream, _)) => {
                let _ = answer(stream, readiness);
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => std::thread::sleep(POLL_INTERVAL),
            Err(_) => std::thread::sleep(POLL_INTERVAL),
        }
    }
}

fn start(arguments: &Arguments) -> Result<(String, Vec<OsString>, TcpListener), String> {
    let describe = |path: &Path, error: io::Error| format!("{}: {error}", path.display());
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&arguments.work_dir)
        .map_err(|error| describe(&arguments.work_dir, error))?;
    // The box runs on copies: the kubelet replaces a mounted file on every change, and the box
    // must keep one identity for its configuration.
    let config = arguments.config_dir.join(CONFIG_FILE);
    let text = fs::read_to_string(&config).map_err(|error| describe(&config, error))?;
    let (text, workload) = configuration(&text, command(&arguments.config_dir)?)?;
    let copy = arguments.work_dir.join(CONFIG_FILE);
    write_atomically(&copy, &text).map_err(|error| describe(&copy, error))?;
    let mounted = arguments.config_dir.join(POLICY_FILE);
    let policy = fs::read_to_string(&mounted).map_err(|error| describe(&mounted, error))?;
    let live = arguments.work_dir.join(POLICY_FILE);
    write_atomically(&live, &policy).map_err(|error| describe(&live, error))?;
    let listener = TcpListener::bind(&arguments.listen).map_err(|error| format!("{}: {error}", arguments.listen))?;
    listener
        .set_nonblocking(true)
        .map_err(|error| format!("{}: {error}", arguments.listen))?;
    Ok((policy, workload, listener))
}

fn main() -> ExitCode {
    let arguments = match arguments() {
        Ok(arguments) => arguments,
        Err(error) => {
            eprintln!(
                "box-launcher: {error}\nusage: box-launcher --config-dir <dir> --work-dir <dir> --records <file> --listen <addr:port>"
            );
            return ExitCode::from(2);
        }
    };
    let (policy, workload, listener) = match start(&arguments) {
        Ok(started) => started,
        Err(error) => {
            eprintln!("box-launcher: {error}");
            return ExitCode::FAILURE;
        }
    };
    let readiness = Mutex::new(Readiness::new(arguments.records.clone()));
    let stop = AtomicBool::new(false);
    let mut policy = Some(policy);

    std::thread::scope(|scope| {
        let code = strands_box::run(
            arguments.work_dir.join(CONFIG_FILE),
            workload,
            strands_box::RunOptions {
                // The library hardens the process first, so the helper threads start here.
                on_ready: Some(Box::new(|| {
                    let started_with = policy.take().unwrap_or_default();
                    scope.spawn(|| watch_policy(&arguments.config_dir, &arguments.work_dir, started_with, &stop));
                    scope.spawn(|| serve(&listener, &readiness, &stop));
                    Ok(())
                })),
                ..Default::default()
            },
        );
        stop.store(true, Ordering::Relaxed);
        code
    })
}
