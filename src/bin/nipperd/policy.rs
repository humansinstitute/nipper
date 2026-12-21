use super::*;
use std::{
    os::unix::process::CommandExt,
    path::Path,
    process::{Command as Process, Stdio},
    time::Instant,
};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Template {
    id: String,
    label: String,
    executable: String,
    command: String,
    #[serde(default)]
    trusted_stdout: bool,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Agent {
    label: String,
    npub: String,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    npub: String,
    template: String,
    effect: String,
    pattern: String,
}

#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Policy {
    agents: Vec<Agent>,
    templates: Vec<Template>,
    rules: Vec<Rule>,
}

#[derive(Default, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Vault {
    pub(super) secrets: BTreeMap<String, String>,
    pub(super) policy: Policy,
    pub(super) pins: BTreeMap<String, String>,
}

pub(super) struct Plan<'a> {
    trusted_stdout: bool,
    executable: &'a str,
    env: BTreeMap<&'a str, &'a str>,
    args: Vec<&'a str>,
}

fn trusted(path: &Path) -> Result<()> {
    ensure!(path.is_absolute() && path.canonicalize()? == path);
    for component in path.ancestors() {
        let meta = fs::symlink_metadata(component)?;
        ensure!(
            !meta.is_symlink() && (meta.uid() == 0 || meta.uid() == unsafe { libc::geteuid() })
        );
        // Sticky system temp directories can contain private test installations.
        ensure!(
            meta.mode() & 0o022 == 0
                || (meta.is_dir() && meta.uid() == 0 && meta.mode() & 0o1000 != 0)
        );
        if component == path {
            ensure!(meta.is_file() && meta.mode() & 0o6000 == 0 && meta.mode() & 0o111 != 0)
        }
    }
    Ok(())
}

impl Template {
    fn fingerprint(&self) -> Result<String> {
        use sha2::{Digest, Sha256};
        let path = Path::new(&self.executable);
        trusted(path)?;
        let mut f = fs::File::open(path)?.take(268435457);
        let mut digest = Sha256::new();
        ensure!(std::io::copy(&mut f, &mut digest)? <= 268435456);
        Ok(hex::encode(digest.finalize()))
    }

    fn plan<'a>(
        &'a self,
        secrets: &'a BTreeMap<String, String>,
        args: &'a [String],
    ) -> Result<Plan<'a>> {
        let path = Path::new(&self.executable);
        ensure!(path.is_absolute());
        let tool = path
            .file_name()
            .and_then(|s| s.to_str())
            .ok_or(anyhow::anyhow!("tool"))?;
        ensure!(
            tool.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
        );
        ensure!(!matches!(
            tool,
            "env" | "sh" | "bash" | "zsh" | "dash" | "fish" | "csh" | "ksh" | "sudo" | "printenv"
        ));
        let mut parts = self.command.split_whitespace().peekable();
        let mut env = BTreeMap::new();
        while let Some((key, value)) = parts.peek().and_then(|p| p.split_once('=')) {
            ensure!(
                key.starts_with(|c: char| c.is_ascii_uppercase())
                    && key
                        .bytes()
                        .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == b'_')
            );
            ensure!(
                !matches!(
                    key,
                    "PATH"
                        | "HOME"
                        | "TMPDIR"
                        | "ENV"
                        | "BASH_ENV"
                        | "SHELLOPTS"
                        | "NODE_OPTIONS"
                        | "RUBYOPT"
                        | "PERL5OPT"
                        | "JAVA_TOOL_OPTIONS"
                        | "CLASSPATH"
                ) && !["LD_", "DYLD_", "PYTHON"]
                    .iter()
                    .any(|s| key.starts_with(s))
            );
            let id = value
                .strip_prefix('<')
                .and_then(|s| s.strip_suffix('>'))
                .ok_or(anyhow::anyhow!("placeholder"))?;
            let secret = secrets.get(id).ok_or(anyhow::anyhow!("missing"))?;
            ensure!(env.insert(key, secret.as_str()).is_none());
            parts.next();
        }
        ensure!(!env.is_empty() && parts.next() == Some(tool));
        let mut expanded = Vec::new();
        let mut inserted = false;
        for word in parts {
            if word == "*" {
                ensure!(!inserted);
                inserted = true;
                expanded.extend(args.iter().map(String::as_str));
            } else {
                ensure!(!word.contains(['<', '>', '*']) && !word.chars().any(char::is_control));
                expanded.push(word);
            }
        }
        ensure!(inserted);
        Ok(Plan {
            trusted_stdout: self.trusted_stdout,
            executable: &self.executable,
            env,
            args: expanded,
        })
    }
}

impl Rule {
    // A final star consumes zero or more complete arguments.
    fn covers(&self, args: &[&str], wild: bool) -> bool {
        let mut prefix: Vec<_> = self.pattern.split_whitespace().collect();
        if prefix.last() == Some(&"*") {
            prefix.pop();
            args.starts_with(&prefix)
        } else {
            !wild && prefix == args
        }
    }
    fn hidden_by(&self, deny: &Rule) -> bool {
        let mut args: Vec<_> = self.pattern.split_whitespace().collect();
        let wild = args.last() == Some(&"*");
        if wild {
            args.pop();
        }
        deny.covers(&args, wild)
    }
}

impl Vault {
    pub(super) fn approve(&mut self, before: &Policy) -> Result<()> {
        self.pins = self.fingerprints();
        for t in &self.policy.templates {
            ensure!(
                self.pins.contains_key(&t.id)
                    || before
                        .templates
                        .iter()
                        .any(|old| old.id == t.id && old.executable == t.executable)
            );
        }
        Ok(())
    }
    pub(super) fn fingerprints(&self) -> BTreeMap<String, String> {
        self.policy
            .templates
            .iter()
            .filter_map(|t| Some((t.id.clone(), t.fingerprint().ok()?)))
            .collect()
    }
    fn ready(&self, t: &Template) -> bool {
        self.pins
            .get(&t.id)
            .is_some_and(|pin| t.fingerprint().as_ref().ok() == Some(pin))
    }

    pub(super) fn check(&self) -> Result<()> {
        let p = &self.policy;
        ensure!(
            self.secrets.len() <= 64
                && p.agents.len() <= 128
                && p.templates.len() <= 64
                && p.rules.len() <= 256
                && serde_json::to_vec(p)?.len() < 48000
        );
        let label =
            |s: &str| !s.trim().is_empty() && s.len() <= 96 && !s.chars().any(char::is_control);
        for (k, v) in &self.secrets {
            ensure!(name(k) && (1..=4096).contains(&v.len()) && !v.contains('\0'))
        }
        let mut keys = std::collections::HashSet::new();
        for a in &p.agents {
            principal(&a.npub)?;
            ensure!(keys.insert(&a.npub) && label(&a.label));
        }
        let mut ids = std::collections::HashSet::new();
        for t in &p.templates {
            ensure!(
                name(&t.id)
                    && !matches!(t.id.as_str(), "list" | "prepare" | "admin" | "describe")
                    && ids.insert(&t.id)
                    && label(&t.label)
            );
            t.plan(&self.secrets, &[])?;
        }
        for r in &p.rules {
            ensure!(
                keys.contains(&r.npub)
                    && ids.contains(&r.template)
                    && matches!(r.effect.as_str(), "allow" | "deny")
            );
            let parts: Vec<String> = r.pattern.split_whitespace().map(String::from).collect();
            ensure!(!parts.is_empty() && valid_args(&parts) && parts.join(" ") == r.pattern);
            for (i, x) in parts.iter().enumerate() {
                ensure!(!x.contains('*') || (x == "*" && i + 1 == parts.len()))
            }
        }
        Ok(())
    }
    fn rules<'a>(&'a self, p: &'a str, id: &'a str) -> impl Iterator<Item = &'a Rule> {
        self.policy
            .rules
            .iter()
            .filter(move |r| r.npub == p && r.template == id)
    }
    pub(super) fn allowed<'a>(&'a self, p: &str, id: &str, args: &'a [String]) -> Result<Plan<'a>> {
        ensure!(valid_args(args));
        let words: Vec<_> = args.iter().map(String::as_str).collect();
        let mut allow = false;
        for r in self.rules(p, id).filter(|r| r.covers(&words, false)) {
            ensure!(r.effect == "allow");
            allow = true;
        }
        ensure!(allow);
        self.policy
            .templates
            .iter()
            .find(|t| t.id == id && self.ready(t))
            .ok_or(anyhow::anyhow!("template"))?
            .plan(&self.secrets, args)
    }
    pub(super) fn discover(&self, p: &str, id: Option<&str>) -> Result<Value> {
        let mut rows = Vec::new();
        for t in &self.policy.templates {
            if id.is_some_and(|x| x != t.id) {
                continue;
            }
            let (deny, allow): (Vec<_>, Vec<_>) =
                self.rules(p, &t.id).partition(|r| r.effect == "deny");
            let grants: Vec<_> = allow
                .into_iter()
                .filter(|a| !deny.iter().any(|d| a.hidden_by(d)))
                .map(|r| &r.pattern)
                .collect();
            if grants.is_empty() || !self.ready(t) {
                continue;
            }
            rows.push(json!({"id":t.id,"label":t.label,"executable":Path::new(&t.executable).file_name().unwrap().to_str(),"allow":grants,"deny":deny.iter().map(|r|&r.pattern).collect::<Vec<_>>(),"usage":format!("nipper {} -- <arguments>",t.id)}));
        }
        ensure!(id.is_none() || !rows.is_empty());
        Ok(json!({"templates":rows}))
    }
}

// Match before replacement, including overlapping and multiline values.
fn redact(text: &str, env: &BTreeMap<&str, &str>) -> String {
    let mut out = String::new();
    let mut end = 0;
    for (i, c) in text.char_indices() {
        for value in env.values() {
            if text[i..].starts_with(value) {
                if i >= end {
                    out.push_str("[redacted]")
                }
                end = end.max(i + value.len());
            }
        }
        if i >= end {
            out.push(c)
        }
    }
    out
}

impl Plan<'_> {
    pub(super) fn execute(self, timeout: Duration, cancelled: &AtomicBool) -> Result<Value> {
        use std::io::Seek;
        use std::os::unix::process::ExitStatusExt;
        let dir = tempfile::Builder::new()
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir()?;
        let work = dir.path().canonicalize()?;
        let capture = self
            .trusted_stdout
            .then(|| tempfile::tempfile_in(&work))
            .transpose()?;
        let stdout = match &capture {
            Some(f) => Stdio::from(f.try_clone()?),
            None => Stdio::null(),
        };
        let mut cmd = Process::new(self.executable);
        cmd.args(self.args)
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("HOME", &work)
            .env("TMPDIR", &work)
            .envs(&self.env)
            .current_dir(dir.path())
            .stdin(Stdio::null())
            .stdout(stdout)
            .stderr(Stdio::null())
            .process_group(0);
        // Only async-signal-safe system calls after fork.
        unsafe {
            cmd.pre_exec(|| {
                for (resource, max) in [
                    (libc::RLIMIT_CORE, 0),
                    (libc::RLIMIT_FSIZE, 16 * 1024 * 1024),
                    (libc::RLIMIT_CPU, 15),
                ] {
                    if libc::setrlimit(
                        resource,
                        &libc::rlimit {
                            rlim_cur: max,
                            rlim_max: max,
                        },
                    ) != 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                libc::umask(0o077);
                Ok(())
            });
        }
        ensure!(!cancelled.load(Ordering::Acquire));
        let mut child = cmd.spawn()?;
        let start = Instant::now();
        // Keep the leader unreaped until group cleanup to prevent PID reuse.
        let finished = loop {
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::waitid(
                    libc::P_PID,
                    child.id() as _,
                    &mut info,
                    libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if rc != 0 || cancelled.load(Ordering::Acquire) || start.elapsed() >= timeout {
                break false;
            }
            if unsafe { info.si_pid() } != 0 {
                break true;
            }
            std::thread::sleep(Duration::from_millis(20));
        };
        unsafe {
            libc::kill(-(child.id() as i32), libc::SIGKILL);
        }
        let status = child.wait()?;
        ensure!(finished && !cancelled.load(Ordering::Acquire));
        let code = status
            .code()
            .unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
        let mut response = json!({"ok":status.success(),"exit":code});
        if let Some(mut file) = capture {
            file.rewind()?;
            let mut bytes = Vec::new();
            file.take((LIMIT + 1) as u64).read_to_end(&mut bytes)?;
            let output = std::str::from_utf8(&bytes)
                .ok()
                .filter(|s| s.len() <= LIMIT)
                .map(|s| redact(s, &self.env))
                .filter(|s| s.len() <= LIMIT);
            response["stdout"] = json!(output);
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn overlapping_secrets() {
        assert_eq!(
            redact(
                "ok abcdef x\ny",
                &BTreeMap::from([("A", "abcd"), ("B", "cdef"), ("C", "x\ny")])
            ),
            "ok [redacted] [redacted]"
        );
    }
    #[test]
    fn deadline() {
        let plan = Plan {
            trusted_stdout: false,
            executable: "/bin/sleep",
            args: vec!["10"],
            env: BTreeMap::new(),
        };
        let t = Instant::now();
        assert!(
            plan.execute(Duration::from_millis(100), &AtomicBool::new(false))
                .is_err()
        );
        assert!(t.elapsed() >= Duration::from_millis(100) && t.elapsed() < Duration::from_secs(3));
    }
}
