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
use std::sync::atomic::{AtomicBool, Ordering};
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
        e.tags.len() == 4
            && e.tags.iter().any(|[k, v]| k == "nonce"
                && v.len() == 48
                && v.bytes().all(|c| c.is_ascii_hexdigit()))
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
#[path = "nipperd/policy.rs"]
mod policy;
use policy::{Policy, Vault};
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
        let v: Vault = serde_json::from_slice(&data)?;
        v.check()?;
        Ok(v)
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
        value: String,
    },
    Rotate {
        id: String,
        value: String,
        instance: String,
    },
    Remove {
        id: String,
    },
    Review {
        policy: Policy,
    },
    Apply {
        policy: Policy,
        review: String,
    },
    Simulate {
        npub: String,
        template: String,
        args: Vec<String>,
    },
}
struct State {
    cancelled: Arc<AtomicBool>,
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
        let mut v = self.vault.clone();
        match op {
            Admin::Status {} => {
                return Ok(
                    json!({"instance":self.instance,"pins":v.pins,"current":v.fingerprints(),"secrets":v.secrets.keys().collect::<Vec<_>>(),"policy":v.policy,"encrypted":self.disk.is_some(),"audit":self.audit}),
                );
            }
            Admin::Simulate {
                npub,
                template,
                args,
            } => {
                return Ok(
                    json!({"decision":if v.allowed(&npub,&template,&args).is_ok(){"allow"}else{"deny"}}),
                );
            }
            Admin::Put { id, value } => {
                ensure!(v.secrets.insert(id, value).is_none());
            }
            Admin::Rotate {
                id,
                value,
                instance,
            } => {
                ensure!(instance == self.instance && v.secrets.insert(id, value).is_some());
            }
            Admin::Remove { id } => ensure!(v.secrets.remove(&id).is_some()),
            Admin::Review { policy } => {
                let before = std::mem::replace(&mut v.policy, policy);
                v.check()?;
                let ticket = random();
                let old_pins = v.pins.clone();
                v.approve(&before)?;
                self.review = Some((ticket.clone(), hash(&serde_json::to_vec(&v)?)));
                return Ok(
                    json!({"review":ticket,"before":before,"after":v.policy,"oldPins":old_pins,"pins":v.pins}),
                );
            }
            Admin::Apply { policy, review } => {
                let before = std::mem::replace(&mut v.policy, policy);
                v.check()?;
                v.approve(&before)?;
                ensure!(self.review.take() == Some((review, hash(&serde_json::to_vec(&v)?))));
            }
        }
        v.check()?;
        if let Some(d) = &self.disk {
            d.save(&v)?
        }
        self.review = None;
        self.cancelled.store(true, Ordering::Release);
        self.cancelled = Arc::new(AtomicBool::new(false));
        self.instance = random();
        self.vault = v;
        Ok(json!({"ok":true}))
    }
    fn handle(
        state: &Mutex<State>,
        admin: bool,
        path: &str,
        auth: &str,
        b: &[u8],
    ) -> Result<Value> {
        let mut guard = state.lock().unwrap();
        if admin {
            ensure!(path == "/admin");
            return guard.manage(serde_json::from_slice(b)?);
        }
        if path == "/instance" {
            return Ok(json!({"instance":guard.instance}));
        }
        ensure!(path == "/v1/exec");
        let mut actor = None;
        let mut action = None;
        let mut decision = "deny";
        let result = (|| -> Result<Value> {
            let p = verify(auth, b, &mut guard.seen)?;
            actor = Some(p.clone());
            let c: Command = serde_json::from_slice(b)?;
            ensure!(c.instance == guard.instance);
            let vault = guard.vault.clone();
            let cancelled = guard.cancelled.clone();
            drop(guard);
            match c.operation {
                Operation::List {} => {
                    action = Some("list".to_string());
                    let data = vault.discover(&p, None)?;
                    decision = "allow";
                    Ok(data)
                }
                Operation::Describe { template } => {
                    let data = vault.discover(&p, Some(&template))?;
                    action = Some(template);
                    decision = "allow";
                    Ok(data)
                }
                Operation::Run { template, args } => {
                    let plan = vault.allowed(&p, &template, &args)?;
                    action = Some(template);
                    decision = "failed";
                    let response = plan.execute(Duration::from_secs(15), &cancelled)?;
                    if response["ok"] == true {
                        decision = "allow"
                    }
                    Ok(response)
                }
            }
        })();
        let mut guard = state.lock().unwrap();
        if guard.audit.len() == 100 {
            guard.audit.pop_front();
        }
        guard
            .audit
            .push_back(json!({"time":now(),"actor":actor,"action":action,"result":decision}));
        result
    }
}
fn serve(l: UnixListener, admin: bool, state: Arc<Mutex<State>>) {
    for mut s in l.incoming().flatten() {
        let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
        let result = read(&s).and_then(|(p, a, b)| State::handle(&state, admin, &p, &a, &b));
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
        cancelled: Arc::new(AtomicBool::new(false)),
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
    fn encrypted_round_trip_and_tamper() {
        let dir = tempfile::tempdir().unwrap();
        let mut disk = Disk {
            key: XChaCha20Poly1305::new((&[7; 32]).into()),
            path: dir.path().join("vault"),
        };
        let mut v = Vault::default();
        v.secrets.insert("demo".into(), "disposable".into());
        disk.save(&v).unwrap();
        assert_eq!(disk.load().unwrap().secrets["demo"], "disposable");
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
    fn legacy_data_is_never_rewritten() {
        let dir = tempfile::tempdir().unwrap();
        let d = Disk {
            key: XChaCha20Poly1305::new((&[7; 32]).into()),
            path: dir.path().join("old"),
        };
        let nonce = XChaCha20Poly1305::generate_nonce(&mut OsRng);
        let data = d
            .key
            .encrypt(&nonce, br#"{"credentials":{},"rules":[]}"#.as_slice())
            .unwrap();
        let original = [nonce.as_slice(), &data].concat();
        fs::write(&d.path, &original).unwrap();
        assert!(d.load().is_err());
        assert_eq!(fs::read(&d.path).unwrap(), original);
    }
}
