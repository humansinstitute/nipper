// External signer fixture. No signer is linked into either product binary.
use base64::{Engine, engine::general_purpose::STANDARD};
use bech32::ToBase32;
use nipper::*;
use secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
struct Guard(std::process::Child);
impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
#[test]
fn disposable_cli_demo() {
    let d = tempfile::Builder::new()
        .prefix("nipper")
        .tempdir_in("/tmp")
        .unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let env = [
        ("NIPPER_ADMIN", d.path().join("admin")),
        ("NIPPER_SOCKET", d.path().join("exec")),
    ];
    let _daemon = Guard(
        Command::new(env!("CARGO_BIN_EXE_nipperd"))
            .envs(env.clone())
            .arg("--memory")
            .spawn()
            .unwrap(),
    );
    for _ in 0..100 {
        if env[1].1.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20))
    }
    let cli = |args: &str, input: &str, ok: bool| {
        let mut proc = Command::new(env!("CARGO_BIN_EXE_nipper"))
            .envs(env.clone())
            .args(args.split_whitespace())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        proc.stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let out = proc.wait_with_output().unwrap();
        assert_eq!(out.status.success(), ok);
        for b in [&out.stdout, &out.stderr] {
            assert!(!String::from_utf8_lossy(b).contains("disposable"))
        }
        if ok {
            serde_json::from_slice::<Value>(&out.stdout).unwrap()
        } else {
            Value::Null
        }
    };
    let admin = |v: Value| cli("admin", &v.to_string(), true);
    let secp = Secp256k1::new();
    let pair = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[1; 32]).unwrap());
    let key = pair.x_only_public_key().0;
    let p = bech32::encode("npub", key.serialize().to_base32(), bech32::Variant::Bech32).unwrap();
    println!("Demo {p}");
    admin(json!({"op":"put","id":"demo","value":{"action":"github.repo","token":"disposable"}}));
    let simulate = |r: &str| {
        admin(json!({"op":"simulate","npub":p,"credential":"demo","args":["gh","repo","view",r]}))["decision"].clone()
    };
    assert_eq!(simulate("acme/api"), "deny");
    let rule = |effect: &str, resource: &str| json!({"npub":p,"credential":"demo","action":"github.repo","resource":resource,"effect":effect});
    let rules = json!([rule("deny", "acme/private"), rule("allow", "acme/*")]);
    assert_eq!(
        rules,
        serde_json::from_str::<Value>(include_str!("../examples/disposable.json")).unwrap()["rules"]
    );
    let review = || admin(json!({"op":"review","rules":rules}))["review"].clone();
    cli(
        "admin",
        &json!({"op":"apply","review":review(),"rules":[]}).to_string(),
        false,
    );
    admin(json!({"op":"apply","review":review(),"rules":rules}));
    assert_eq!(simulate("acme/api"), "allow");
    assert_eq!(simulate("acme/private"), "deny");
    assert_eq!(simulate("other/api"), "deny");
    println!("Reviewed wildcard grant, explicit deny and default deny verified");
    let prep = cli(
        "prepare --credential demo -- gh repo view acme/private",
        "",
        true,
    );
    let sign = |e: &Value| {
        let id = hash(
            &serde_json::to_vec(&json!([
                0,
                key.to_string(),
                e["created_at"],
                e["kind"],
                e["tags"],
                e["content"]
            ]))
            .unwrap(),
        );
        let sig = secp.sign_schnorr_no_aux_rand(
            &Message::from_digest_slice(&hex::decode(&id).unwrap()).unwrap(),
            &pair,
        );
        let mut event = e.clone();
        event["id"] = json!(id);
        event["sig"] = json!(sig.to_string());
        event["pubkey"] = json!(key.to_string());
        format!("Nostr {}", STANDARD.encode(event.to_string()))
    };
    let exec = "exec --auth-stdin --credential demo -- gh repo view acme/private";
    let event = &prep["event"];
    for i in 0..5 {
        let mut e = event.clone();
        match i {
            0 => e["created_at"] = json!(now() - 70),
            1 => e["tags"][0][1] = json!("http://evil"),
            2 => e["tags"][1][1] = json!("GET"),
            3 => e["tags"][2][1] = json!("wrong"),
            _ => e["kind"] = json!(1),
        };
        cli(exec, &sign(&e), false);
    }
    let auth = sign(event);
    cli(&exec.replace("acme", "other"), &auth, false);
    cli(exec, &auth, false);
    cli(exec, &auth, false);
    let status = admin(json!({"op":"status"}));
    let log = status["audit"].as_array().unwrap();
    assert_eq!(log.len(), 8);
    assert_eq!(log[6]["actor"], p);
    assert_eq!(log.iter().filter(|x| !x["actor"].is_null()).count(), 1);
    cli("admin", r#"{"op":"status","token":"disposable"}"#, false);
    let reversed = json!([rule("allow", "acme/*"), rule("deny", "acme/private")]);
    let ticket = admin(json!({"op":"review","rules":reversed}))["review"].clone();
    admin(json!({"op":"apply","review":ticket,"rules":reversed}));
    assert_eq!(simulate("acme/private"), "deny");
    let stale = review();
    admin(json!({"op":"remove","id":"demo"}));
    admin(json!({"op":"put","id":"demo","value":{"action":"github.repo","token":"disposable"}}));
    cli(
        "admin",
        &json!({"op":"apply","review":stale,"rules":rules}).to_string(),
        false,
    );
    assert_eq!(simulate("acme/api"), "deny");
    println!("Signed denial, tamper, freshness, replay and redaction verified");
}

#[test]
fn private_paths() {
    use std::{
        fs,
        os::unix::fs::{PermissionsExt, symlink},
    };
    let dir = tempfile::tempdir_in("/tmp").unwrap();
    let root = dir.path();
    let shared = root.join("shared");
    fs::create_dir(&shared).unwrap();
    fs::set_permissions(root, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&shared, fs::Permissions::from_mode(0o750)).unwrap();
    let alias = root.join("alias");
    symlink(root, &alias).unwrap();
    let vault = root.join("vault");
    symlink(root.join("missing"), &vault).unwrap();
    let admin = root.join("admin");
    let exec = shared.join("exec");
    assert!(check_parent(&exec, false).is_ok());
    for (a, e, v) in [
        (shared.join("admin"), exec.clone(), None),
        (alias.join("admin"), exec.clone(), None),
        (admin.clone(), exec.clone(), Some(shared.join("vault"))),
        (admin.clone(), exec.clone(), Some(vault)),
        (admin.clone(), root.join("bad/exec"), None),
    ] {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_nipperd"));
        cmd.env("NIPPER_ADMIN", &a)
            .env("NIPPER_SOCKET", e)
            .stdin(Stdio::piped())
            .stderr(Stdio::null());
        if let Some(path) = v {
            cmd.arg("--vault").arg(path);
        } else {
            cmd.arg("--memory");
        }
        let mut daemon = Guard(cmd.spawn().unwrap());
        let _ = daemon.0.stdin.take().unwrap().write_all(&[7; 32]);
        for _ in 0..100 {
            if daemon.0.try_wait().unwrap().is_some() {
                break;
            }
            std::thread::sleep(std::time::Duration::from_millis(10));
        }
        assert_eq!(daemon.0.try_wait().unwrap().unwrap().code(), Some(1));
    }
    assert!(!shared.join("vault").exists());
    assert!(!root.join("missing").exists());
}
