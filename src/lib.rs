use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{BufRead, BufReader, Read, Write},
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream,
    },
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
pub const LIMIT: usize = 65536;
pub fn hash(b: &[u8]) -> String {
    hex::encode(Sha256::digest(b))
}
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}
pub fn tags(body: &[u8]) -> Value {
    json!([
        ["u", "http://nipper.local/v1/exec"],
        ["method", "POST"],
        ["payload", hash(body)]
    ])
}
pub fn socket(admin: bool) -> Result<String> {
    Ok(env::var(if admin {
        "NIPPER_ADMIN"
    } else {
        "NIPPER_SOCKET"
    })?)
}
pub fn check_parent(path: &Path, private: bool) -> Result<()> {
    ensure!(path.is_absolute() && path.file_name().is_some());
    let parent = path.parent().ok_or(anyhow::anyhow!("missing parent"))?;
    let meta = fs::symlink_metadata(parent)?;
    // SAFETY: geteuid takes no arguments and has no preconditions.
    let uid = unsafe { libc::geteuid() };
    ensure!(meta.is_dir() && meta.uid() == uid);
    let mode = meta.mode() & 0o777;
    ensure!(mode == 0o700 || (!private && mode == 0o750));
    Ok(())
}
pub fn request(path: &str, body: &str, auth: &str) -> Result<String> {
    ensure!(body.len() <= LIMIT && auth.bytes().all(|b| b.is_ascii_graphic() || b == 32));
    let admin = path == "/admin";
    #[cfg(target_os = "macos")]
    let endpoint =
        if env::var_os("NIPPER_ADMIN").is_none() && env::var_os("NIPPER_SOCKET").is_none() {
            let name = if admin { "admin" } else { "exec" };
            let path = format!("{}/.nipper-preview/{name}.sock", env::var("HOME")?);
            check_parent(Path::new(&path), true)?;
            path
        } else {
            socket(admin)?
        };
    #[cfg(not(target_os = "macos"))]
    let endpoint = socket(admin)?;
    if path == "/admin" {
        let file = Path::new(&endpoint);
        check_parent(file, true)?;
        let meta = fs::symlink_metadata(file)?;
        ensure!(
            meta.file_type().is_socket()
                && meta.mode() & 0o777 == 0o600
                && meta.uid() == fs::metadata(file.parent().unwrap())?.uid()
        );
    }
    let mut s = UnixStream::connect(endpoint)?;
    s.set_read_timeout(Some(Duration::from_secs(35)))?;
    write!(
        s,
        "POST {path} HTTP/1.1\r\nHost: nipper.local\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAuthorization: {auth}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )?;
    let mut out = String::new();
    s.take(2_000_000).read_to_string(&mut out)?;
    let (head, data) = out
        .split_once("\r\n\r\n")
        .ok_or(anyhow::anyhow!("invalid"))?;
    ensure!(head.starts_with("HTTP/1.1 200 "));
    Ok(data.into())
}
pub fn admin(body: &str) -> Result<String> {
    request("/admin", body, "")
}
struct Deadline<'a>(&'a UnixStream, std::time::Instant);
impl Read for Deadline<'_> {
    fn read(&mut self, b: &mut [u8]) -> std::io::Result<usize> {
        let remaining = self.1.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return Err(std::io::ErrorKind::TimedOut.into());
        }
        self.0.set_read_timeout(Some(remaining))?;
        self.0.read(b)
    }
}
pub fn read(s: &UnixStream) -> Result<(String, String, Vec<u8>)> {
    let s = Deadline(s, std::time::Instant::now() + Duration::from_secs(3));
    let mut r = BufReader::new(s.take((LIMIT + 8192) as u64));
    let mut h = String::new();
    loop {
        let n = r.read_line(&mut h)?;
        ensure!(n > 0 && h.len() <= 8192 && h.ends_with("\r\n"));
        if n == 2 {
            break;
        }
    }
    let mut lines = h.split("\r\n");
    let path = lines
        .next()
        .unwrap()
        .strip_prefix("POST ")
        .and_then(|x| x.strip_suffix(" HTTP/1.1"))
        .ok_or(anyhow::anyhow!("invalid"))?;
    let mut headers = std::collections::HashMap::new();
    for line in lines.take_while(|x| !x.is_empty()) {
        let (k, v) = line.split_once(": ").ok_or(anyhow::anyhow!("invalid"))?;
        let k = k.to_ascii_lowercase();
        ensure!(
            matches!(
                k.as_str(),
                "authorization"
                    | "host"
                    | "content-length"
                    | "content-type"
                    | "connection"
                    | "user-agent"
                    | "accept"
            ) && headers.insert(k, v).is_none()
        );
    }
    ensure!(
        headers.get("host") == Some(&"nipper.local")
            && headers.get("content-type") == Some(&"application/json")
    );
    let len = headers
        .get("content-length")
        .unwrap_or(&"")
        .parse::<usize>()?;
    ensure!(len <= LIMIT);
    let mut b = vec![0; len];
    r.read_exact(&mut b)?;
    Ok((
        path.into(),
        headers.get("authorization").unwrap_or(&"").to_string(),
        b,
    ))
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Command {
    pub instance: String,
    pub operation: Operation,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
pub enum Operation {
    List {},
    Describe { template: String },
    Run { template: String, args: Vec<String> },
}
pub fn name(s: &str) -> bool {
    s.len() <= 63
        && s.as_bytes().first().is_some_and(u8::is_ascii_alphanumeric)
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-_".contains(&b))
}
pub fn valid_args(args: &[String]) -> bool {
    args.len() <= 64
        && args
            .iter()
            .all(|a| !a.is_empty() && a.len() <= 1024 && !a.chars().any(char::is_control))
}
