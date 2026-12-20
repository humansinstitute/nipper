use anyhow::{Result, bail, ensure};
use base64::{Engine, engine::general_purpose::STANDARD};
use bech32::ToBase32;
use chacha20poly1305::{
    AeadCore, KeyInit, XChaCha20Poly1305,
    aead::{Aead, OsRng},
};
use nipper::*;
use secp256k1::{Message, Secp256k1, XOnlyPublicKey, schnorr::Signature};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, VecDeque},
    fs,
    io::{Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
        net::UnixListener,
    },
    sync::{Arc, Mutex},
    time::Duration,
};
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Event {
    id: String,
    pubkey: String,
    created_at: u64,
    kind: u32,
    tags: Vec<[String; 2]>,
    content: String,
    sig: String,
}
fn npub(key: XOnlyPublicKey) -> Result<String> {
    Ok(bech32::encode(
        "npub",
        key.serialize().to_base32(),
        bech32::Variant::Bech32,
    )?)
}
fn principal(s: &str) -> Result<()> {
    use bech32::FromBase32;
    let (_, data, _) = bech32::decode(s)?;
    ensure!(npub(XOnlyPublicKey::from_slice(&Vec::<u8>::from_base32(&data)?)?)? == s);
    Ok(())
}
fn verify(auth: &str, b: &[u8], seen: &mut HashMap<String, u64>) -> Result<String> {
    let e: Event =
        serde_json::from_slice(&STANDARD.decode(auth.strip_prefix("Nostr ").unwrap_or(""))?)?;
    let t = now();
    ensure!(e.kind == 27235 && e.content.is_empty() && t.abs_diff(e.created_at) < 60);
    let expected = tags(b);
    ensure!(
        e.tags.len() == 3
            && expected
                .as_array()
                .unwrap()
                .iter()
                .all(|v| e.tags.iter().any(|x| json!(x) == *v))
    );
    let key = e.pubkey.parse::<XOnlyPublicKey>()?;
    ensure!(key.to_string() == e.pubkey);
    let digest = hash(&serde_json::to_vec(&json!([
        0,
        e.pubkey,
        e.created_at,
        e.kind,
        e.tags,
        e.content
    ]))?);
    ensure!(digest == e.id);
    Secp256k1::verification_only().verify_schnorr(
        &e.sig.parse::<Signature>()?,
        &Message::from_digest_slice(&hex::decode(digest)?)?,
        &key,
    )?;
    seen.retain(|_, ts| ts.saturating_add(60) > t);
    ensure!(seen.len() < 16384 && seen.insert(e.id, e.created_at).is_none());
    npub(key)
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Credential {
    action: String,
    token: String,
    #[serde(default)]
    origin: String,
    #[serde(default)]
    app: String,
    #[serde(default)]
    image: String,
}
impl Credential {
    fn validate(&self) -> Result<()> {
        ensure!(
            (1..=4096).contains(&self.token.len())
                && self.token.bytes().all(|c| c.is_ascii_graphic())
        );
        if self.action == "github.repo" {
            ensure!(self.origin.is_empty() && self.app.is_empty() && self.image.is_empty())
        } else {
            let u = url::Url::parse(&self.origin)?;
            ensure!(
                self.action == "caprover.deploy"
                    && u.scheme() == "https"
                    && u.origin().ascii_serialization() == self.origin
                    && name(&self.app)
                    && self.origin.len() <= 512
                    && self.image.len() <= 512
                    && !self.image.is_empty()
                    && self
                        .image
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"./:@_-".contains(&b))
            );
        }
        Ok(())
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Rule {
    npub: String,
    credential: String,
    action: String,
    resource: String,
    effect: String,
}
#[derive(Default, Serialize, Deserialize)]
struct Vault {
    credentials: BTreeMap<String, Credential>,
    rules: Vec<Rule>,
}
impl Vault {
    fn check(&self, rules: &[Rule]) -> Result<()> {
        ensure!(rules.len() <= 128);
        for r in rules {
            principal(&r.npub)?;
            ensure!(
                matches!(r.effect.as_str(), "allow" | "deny")
                    && resource(&r.action, &r.resource, true)
                    && self
                        .credentials
                        .get(&r.credential)
                        .is_some_and(|c| c.action == r.action)
            );
        }
        Ok(())
    }
    fn allowed(&self, p: &str, c: &Command) -> Result<&Credential> {
        let (a, r) = parse(&c.args)?;
        let cred = self
            .credentials
            .get(&c.credential)
            .ok_or(anyhow::anyhow!("missing"))?;
        ensure!(cred.action == a && (a != "caprover.deploy" || cred.app == r));
        let mut yes = false;
        for rule in &self.rules {
            if rule.npub == p
                && rule.credential == c.credential
                && rule.action == a
                && rule
                    .resource
                    .split('/')
                    .zip(r.split('/'))
                    .all(|(x, y)| x == "*" || x == y)
            {
                ensure!(rule.effect == "allow");
                yes = true
            }
        }
        ensure!(yes);
        Ok(cred)
    }
}
fn adapter(c: &Credential, r: &str, #[cfg(test)] mock: Option<&str>) -> Result<()> {
    let gh = c.action == "github.repo";
    let base = if gh {
        "https://api.github.com"
    } else {
        &c.origin
    };
    #[cfg(test)]
    let base = mock.unwrap_or(base);
    let agent = ureq::AgentBuilder::new()
        .redirects(0)
        .timeout(Duration::from_secs(15))
        .build();
    let res = if gh {
        agent
            .get(&format!("{base}/repos/{r}"))
            .set("User-Agent", "nipper/0.1")
            .set("Authorization", &format!("Bearer {}", c.token))
            .call()?
    } else {
        let def = json!({"schemaVersion":2,"imageName":c.image}).to_string();
        agent
            .post(&format!("{base}/api/v2/user/apps/appData/{r}/?detached=1"))
            .set("x-captain-auth", &c.token)
            .set("x-namespace", "captain")
            .send_json(json!({"captainDefinitionContent":def}))?
    };
    ensure!(res.status() == 200);
    if !gh {
        let v: Value = serde_json::from_reader(res.into_reader().take(65536))?;
        ensure!(v["status"] == 101)
    }
    Ok(())
}
struct Disk {
    path: std::path::PathBuf,
    key: XChaCha20Poly1305,
}
impl Disk {
    fn load(&self) -> Result<Vault> {
        let b = fs::read(&self.path)?;
        ensure!(b.len() > 24);
        let data = self
            .key
            .decrypt((&b[..24]).into(), &b[24..])
            .map_err(|_| anyhow::anyhow!("locked"))?;
        Ok(serde_json::from_slice(&data)?)
    }
    fn save(&self, v: &Vault) -> Result<()> {
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        let data = self
            .key
            .encrypt(&nonce, serde_json::to_vec(v)?.as_slice())
            .map_err(|_| anyhow::anyhow!("locked"))?;
        let tmp = self
            .path
            .with_extension(format!("new-{}", hex::encode(nonce)));
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)?;
        f.write_all(&nonce)?;
        f.write_all(&data)?;
        f.sync_all()?;
        fs::rename(tmp, &self.path)?;
        Ok(())
    }
}
#[derive(Deserialize)]
#[serde(tag = "op", rename_all = "lowercase", deny_unknown_fields)]
enum Admin {
    Status {},
    Put {
        id: String,
        value: Credential,
    },
    Remove {
        id: String,
    },
    Review {
        rules: Vec<Rule>,
    },
    Apply {
        rules: Vec<Rule>,
        review: String,
    },
    Simulate {
        npub: String,
        credential: String,
        args: Vec<String>,
    },
}
struct State {
    #[cfg(test)]
    mock: Option<String>,
    instance: String,
    seen: HashMap<String, u64>,
    vault: Vault,
    disk: Option<Disk>,
    audit: VecDeque<Value>,
    review: Option<(String, String)>,
}
fn random() -> String {
    hex::encode(XChaCha20Poly1305::generate_nonce(&mut OsRng))
}
impl State {
    fn manage(&mut self, op: Admin) -> Result<Value> {
        let mut v: Vault = serde_json::from_value(serde_json::to_value(&self.vault)?)?;
        match op {
            Admin::Status {} => {
                return Ok(
                    json!({"credentials":v.credentials.iter().map(|(id,c)|json!({"id":id,"action":c.action,"app":c.app,"origin":c.origin,"image":c.image})).collect::<Vec<_>>(),"rules":v.rules,"encrypted":self.disk.is_some(),"audit":self.audit}),
                );
            }
            Admin::Simulate {
                npub,
                credential,
                args,
            } => {
                return Ok(
                    json!({"decision":if v.allowed(&npub,&Command{instance:String::new(),credential,args}).is_ok(){"allow"}else{"deny"}}),
                );
            }
            Admin::Put { id, value } => {
                ensure!(name(&id) && v.credentials.len() < 64 && !v.credentials.contains_key(&id));
                value.validate()?;
                v.credentials.insert(id, value);
            }
            Admin::Remove { id } => {
                ensure!(v.credentials.remove(&id).is_some());
                v.rules.retain(|r| r.credential != id)
            }
            Admin::Review { rules } => {
                v.check(&rules)?;
                let ticket = random();
                self.review = Some((ticket.clone(), hash(&serde_json::to_vec(&rules)?)));
                return Ok(json!({"review":ticket,"before":v.rules,"after":rules}));
            }
            Admin::Apply { rules, review } => {
                v.check(&rules)?;
                ensure!(self.review.take() == Some((review, hash(&serde_json::to_vec(&rules)?))));
                v.rules = rules
            }
        }
        if let Some(d) = &self.disk {
            d.save(&v)?
        }
        self.review = None;
        self.instance = random();
        self.vault = v;
        Ok(json!({"ok":true}))
    }
    fn handle(&mut self, admin: bool, path: &str, auth: &str, b: &[u8]) -> Result<Value> {
        if admin {
            ensure!(path == "/admin");
            return self.manage(serde_json::from_slice(b)?);
        }
        if path == "/instance" {
            return Ok(json!({"instance":self.instance}));
        }
        ensure!(path == "/v1/exec");
        let mut actor = None;
        let mut action = None;
        let mut decision = "deny";
        let result = (|| -> Result<Value> {
            let p = verify(auth, b, &mut self.seen)?;
            actor = Some(p.clone());
            let c: Command = serde_json::from_slice(b)?;
            ensure!(c.instance == self.instance);
            let cred = self.vault.allowed(&p, &c)?;
            let (a, r) = parse(&c.args)?;
            action = Some(a);
            decision = "failed";
            adapter(
                cred,
                r,
                #[cfg(test)]
                self.mock.as_deref(),
            )?;
            decision = "allow";
            Ok(json!({"ok":true,"action":a}))
        })();
        if self.audit.len() == 100 {
            self.audit.pop_front();
        }
        self.audit
            .push_back(json!({"time":now(),"actor":actor,"action":action,"result":decision}));
        result
    }
}
fn serve(l: UnixListener, admin: bool, state: Arc<Mutex<State>>) {
    for mut s in l.incoming().flatten() {
        let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
        let result = read(&s).and_then(|(p, a, b)| state.lock().unwrap().handle(admin, &p, &a, &b));
        let (code, body) = match result {
            Ok(v) => ("200 OK", v.to_string()),
            Err(_) => ("403 Forbidden", r#"{"ok":false}"#.to_owned()),
        };
        let _ = write!(
            s,
            "HTTP/1.1 {code}\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
    }
}
fn bind(admin: bool) -> Result<UnixListener> {
    let path = socket(admin)?;
    check_parent(path.as_ref(), admin)?;
    let l = UnixListener::bind(&path)?;
    fs::set_permissions(
        path,
        fs::Permissions::from_mode(if admin { 0o600 } else { 0o660 }),
    )?;
    Ok(l)
}
// Only the per-user memory service owns these two restartable endpoints.
fn login_lock() -> Result<fs::File> {
    use std::os::unix::{fs::FileTypeExt, net::UnixStream};
    let dir = std::path::PathBuf::from(std::env::var("HOME")?).join(".nipper-preview");
    let lock = dir.join("service.lock");
    check_parent(&lock, true)?;
    let file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(lock)?;
    file.try_lock()?;
    for (admin, name) in [(true, "admin.sock"), (false, "exec.sock")] {
        let path = dir.join(name);
        ensure!(path == std::path::Path::new(&socket(admin)?));
        match fs::symlink_metadata(&path) {
            Ok(meta) => {
                ensure!(meta.file_type().is_socket() && meta.uid() == fs::metadata(&dir)?.uid());
                ensure!(
                    matches!(UnixStream::connect(&path), Err(e) if e.kind() == std::io::ErrorKind::ConnectionRefused)
                );
                fs::remove_file(path)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(file)
}

fn run() -> Result<()> {
    let mut vault = Vault::default();
    let args: Vec<_> = std::env::args().skip(1).collect();
    let _lock = if args == ["--login-memory"] {
        Some(login_lock()?)
    } else {
        None
    };
    let disk = match args.as_slice() {
        [f] if f == "--memory" || f == "--login-memory" => None,
        [f, path] if f == "--vault" => {
            let path = std::path::Path::new(path);
            check_parent(path, true)?;
            match fs::symlink_metadata(path) {
                Ok(m) => ensure!(
                    m.is_file()
                        && m.nlink() == 1
                        && m.mode() & 0o777 == 0o600
                        && m.uid() == fs::metadata(path.parent().unwrap())?.uid()
                ),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
                Err(e) => return Err(e.into()),
            }
            let mut k = [0; 32];
            std::io::stdin().read_exact(&mut k)?;
            let d = Disk {
                path: path.into(),
                key: XChaCha20Poly1305::new((&k).into()),
            };
            if d.path.try_exists()? {
                vault = d.load()?
            } else {
                d.save(&vault)?
            }
            Some(d)
        }
        _ => bail!("usage"),
    };
    let a = bind(true)?;
    let e = bind(false)?;
    let state = Arc::new(Mutex::new(State {
        #[cfg(test)]
        mock: None,
        instance: random(),
        vault,
        disk,
        seen: Default::default(),
        audit: Default::default(),
        review: None,
    }));
    let other = state.clone();
    std::thread::spawn(move || serve(a, true, other));
    serve(e, false, state);
    Ok(())
}
fn main() {
    if run().is_err() {
        eprintln!("Nipper startup failed. Check mode, sockets and vault key.");
        std::process::exit(1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_adapters() {
        for gh in [true, false] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            let worker = std::thread::spawn(move || {
                use std::io::{BufRead, BufReader};
                let (mut s, _) = listener.accept().unwrap();
                let mut reader = BufReader::new(&s);
                let mut h = String::new();
                while !h.ends_with("\r\n\r\n") {
                    assert!(reader.read_line(&mut h).unwrap() > 0);
                }
                let h = h.to_lowercase();
                if gh {
                    assert!(h.starts_with("get /repos/acme/api http/1.1"));
                    assert!(h.contains("authorization: bearer disposable"))
                } else {
                    assert!(
                        h.starts_with("post /api/v2/user/apps/appdata/web/?detached=1 http/1.1")
                    );
                    assert!(h.contains("x-captain-auth: disposable"));
                    let n = h
                        .lines()
                        .find_map(|l| l.strip_prefix("content-length: "))
                        .unwrap()
                        .parse()
                        .unwrap();
                    let mut b = vec![0; n];
                    reader.read_exact(&mut b).unwrap();
                    assert!(String::from_utf8(b).unwrap().contains("acme/web:fixed"))
                }
                let body = r#"{"status":101,"echo":"disposable"}"#;
                write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                )
                .unwrap();
            });
            let cred = Credential {
                action: if gh { "github.repo" } else { "caprover.deploy" }.into(),
                token: "disposable".into(),
                origin: "https://invalid.example".into(),
                app: "web".into(),
                image: "acme/web:fixed".into(),
            };
            let mut state = State {
                mock: Some(url),
                instance: random(),
                vault: Vault::default(),
                disk: None,
                seen: Default::default(),
                audit: Default::default(),
                review: None,
            };
            let secp = Secp256k1::new();
            let pair = secp256k1::Keypair::from_secret_key(
                &secp,
                &secp256k1::SecretKey::from_slice(&[2; 32]).unwrap(),
            );
            let key = pair.x_only_public_key().0;
            let (args, resource) = if gh {
                ("gh repo view acme/api", "acme/api")
            } else {
                ("caprover deploy -a web", "web")
            };
            state.vault.rules.push(Rule {
                npub: npub(key).unwrap(),
                credential: "demo".into(),
                action: cred.action.clone(),
                resource: resource.into(),
                effect: "allow".into(),
            });
            state.vault.credentials.insert("demo".into(), cred);
            let b = serde_json::to_vec(&Command {
                instance: state.instance.clone(),
                credential: "demo".into(),
                args: args.split_whitespace().map(String::from).collect(),
            })
            .unwrap();
            let mut command: Command = serde_json::from_slice(&b).unwrap();
            let principal = npub(key).unwrap();
            assert!(state.vault.allowed(&principal, &command).is_ok());
            command.credential = "other".into();
            assert!(state.vault.allowed(&principal, &command).is_err());
            command.credential = "demo".into();
            assert!(state.vault.allowed("other", &command).is_err());
            if !gh {
                state.vault.rules[0].resource = "*".into();
                command.args[3] = "other".into();
                assert!(state.vault.allowed(&principal, &command).is_err());
            }
            let t = now();
            let id = hash(
                &serde_json::to_vec(&json!([0, key.to_string(), t, 27235, tags(&b), ""])).unwrap(),
            );
            let sig = secp.sign_schnorr_no_aux_rand(
                &Message::from_digest_slice(&hex::decode(&id).unwrap()).unwrap(),
                &pair,
            );
            let mut event = json!({"kind":27235,"content":"","created_at":t,"pubkey":key.to_string(),"tags":tags(&b),"id":id,"sig":sig.to_string()});
            let auth = |e: &Value| format!("Nostr {}", STANDARD.encode(e.to_string()));
            let good = auth(&event);
            event["sig"] = json!("00".repeat(64));
            assert!(state.handle(false, "/v1/exec", &auth(&event), &b).is_err());
            let result = state.handle(false, "/v1/exec", &good, &b).unwrap();
            assert_eq!(result["ok"], true);
            assert!(!result.to_string().contains("disposable"));
            assert!(state.handle(false, "/v1/exec", &good, &b).is_err());
            assert!(
                state
                    .handle(false, "/admin", "", br#"{"op":"status"}"#)
                    .is_err()
            );
            assert!(
                !state
                    .manage(Admin::Status {})
                    .unwrap()
                    .to_string()
                    .contains("disposable")
            );
            worker.join().unwrap();
        }
    }
    #[test]
    fn encrypted_round_trip_and_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let mut disk = Disk {
            key: XChaCha20Poly1305::new((&[7; 32]).into()),
            path: dir.path().join("vault"),
        };
        let mut v = Vault::default();
        v.credentials.insert(
            "demo".into(),
            serde_json::from_value(json!({"action":"github.repo","token":"disposable"})).unwrap(),
        );
        disk.save(&v).unwrap();
        assert_eq!(disk.load().unwrap().credentials["demo"].token, "disposable");
        let mut b = fs::read(&disk.path).unwrap();
        assert!(!String::from_utf8_lossy(&b).contains("disposable"));
        disk.key = XChaCha20Poly1305::new((&[6; 32]).into());
        assert!(disk.load().is_err());
        disk.key = XChaCha20Poly1305::new((&[7; 32]).into());
        b[29] ^= 1;
        fs::write(&disk.path, b).unwrap();
        assert!(disk.load().is_err())
    }
    #[test]
    fn closed_grammar() {
        for s in [
            "gh repo view ../admin",
            "gh repo view a/b?url",
            "gh repo view x/y --json",
            "caprover deploy -a --help",
            "caprover deploy -a a;b",
        ] {
            assert!(parse(&s.split_whitespace().map(String::from).collect::<Vec<_>>()).is_err())
        }
    }
}
