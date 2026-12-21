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
        assert_eq!(out.status.success(), ok, "{args}");
        if args == "caprover-a -- error" {
            assert_eq!(out.status.code(), Some(42))
        }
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
    let other = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[2; 32]).unwrap());
    let q = bech32::encode(
        "npub",
        other.x_only_public_key().0.serialize().to_base32(),
        bech32::Variant::Bech32,
    )
    .unwrap();
    let tool = d.path().canonicalize().unwrap().join("novel");
    std::fs::write(&tool,r#"#!/bin/sh
echo "report $TOKEN $SECOND"
echo "$TOKEN" >&2
[ "$PWD" = "$HOME" ] && [ "$TMPDIR" = "$HOME" ] && [ -z "$NIPPER_ADMIN" ] && [ "$SECOND" = disposable-common ] && [ "$1" = fixed ] || exit 1
if [ "$2" = huge ]; then /bin/dd if=/dev/zero bs=1024 count=70; exit 0; fi
if [ "$2" = error ]; then exit 42; fi
if [ "$2" = slow ]; then touch "$0.started"; exec /bin/sleep 10; fi
case "$TOKEN/$2/$3/$4/$5/$6" in
 disposable-A/deploy/end///|disposable-A/deploy/-a/web/end/|disposable-B/inspect/end///|disposable-A/list/end///) exit 0 ;;
 *) exit 1 ;;
esac
"#).unwrap();
    std::fs::set_permissions(&tool, std::fs::Permissions::from_mode(0o700)).unwrap();
    for id in ["A", "B", "common"] {
        admin(json!({"op":"put","id":id,"value":format!("disposable-{id}")}));
    }
    let template = |id: &str, k: &str| json!({"id":id,"label":id,"trusted_stdout":id=="caprover-a","executable":tool,"command":format!("TOKEN=<{k}> SECOND=<common> novel fixed * end")});
    let rule = |np: &str, id: &str, e: &str, r: &str| json!({"npub":np,"template":id,"pattern":r,"effect":e});
    let a = "caprover-a";
    let b = "caprover-b";
    let policy = json!({"agents":[{"label":"One","npub":p},{"label":"Two","npub":q}],"templates":[template(a,"A"),template(b,"B")],"rules":[rule(&p,a,"allow","*"),rule(&p,a,"deny","deploy -a private"),rule(&p,b,"allow","inspect"),rule(&q,a,"allow","list"),rule(&q,a,"allow","deploy *"),rule(&q,a,"deny","deploy -a private *"),rule(&q,b,"allow","inspect"),rule(&q,b,"deny","*")]});
    let simulate = |arg: &str| {
        admin(json!({"op":"simulate","npub":p,"template":a,"args":arg.split_whitespace().collect::<Vec<_>>()}))["decision"].clone()
    };
    assert_eq!(simulate("list"), "deny");
    let review = || admin(json!({"op":"review","policy":policy}))["review"].clone();
    let mut changed = policy.clone();
    changed["rules"] = json!([]);
    cli(
        "admin",
        &json!({"op":"apply","policy":changed,"review":review()}).to_string(),
        false,
    );
    for bad in [
        "TOKEN=<missing> novel *",
        "TOKEN=<A> novel * *",
        "TOKEN=<A> novel <B> *",
        "PATH=<A> novel *",
        "TOKEN=<A> other *",
        "TOKEN=<B> novel",
    ] {
        let mut invalid = policy.clone();
        invalid["templates"][0]["command"] = json!(bad);
        cli(
            "admin",
            &json!({"op":"review","policy":invalid}).to_string(),
            false,
        );
    }
    admin(json!({"op":"apply","review":review(),"policy":policy}));
    cli("admin", r#"{"op":"remove","id":"A"}"#, false);
    assert_eq!(simulate("deploy -a web"), "allow");
    assert_eq!(simulate("deploy -a private"), "deny");
    let sign = |pair: &Keypair, e: &Value| {
        let key = pair.x_only_public_key().0;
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
            pair,
        );
        let mut event = e.clone();
        event["id"] = json!(id);
        event["sig"] = json!(sig.to_string());
        event["pubkey"] = json!(key.to_string());
        format!("Nostr {}", STANDARD.encode(event.to_string()))
    };
    let prepare = |args: &str| cli(&format!("prepare {args}"), "", true)["event"].clone();
    let signed = |who: &Keypair, args: &str, ok: bool| cli(args, &sign(who, &prepare(args)), ok);
    let exec = "caprover-a -- deploy -a web";
    let event = prepare(exec);
    for i in 0..5 {
        let mut e = event.clone();
        match i {
            0 => e["created_at"] = json!(now() - 70),
            1 => e["tags"][0][1] = json!("http://evil"),
            2 => e["tags"][1][1] = json!("GET"),
            3 => e["tags"][2][1] = json!("wrong"),
            _ => e["kind"] = json!(1),
        };
        cli(exec, &sign(&pair, &e), false);
    }
    let auth = sign(&pair, &event);
    cli("caprover-b -- deploy -a web", &auth, false);
    cli("caprover-a -- deploy -a other", &auth, false);
    cli("list", &auth, false);
    cli(exec, "Nostr invalid", false);
    assert_eq!(
        cli(exec, &auth, true),
        json!({"ok":true,"exit":0,"stdout":"report [redacted] [redacted]\n"})
    );
    cli(exec, &auth, false);
    assert_eq!(
        signed(&pair, "caprover-b -- inspect", true),
        json!({"ok":true,"exit":0})
    );
    assert_eq!(
        signed(&pair, "caprover-a -- huge", true),
        json!({"ok":true,"exit":0,"stdout":null})
    );
    signed(&pair, "caprover-a -- error", false);
    signed(&other, "caprover-a -- list", true);
    signed(&other, exec, true);
    signed(&other, "caprover-a -- deploy", true);
    signed(&other, "caprover-a -- deploy -a private extra", false);
    signed(&other, "caprover-a -- deployx", false);
    signed(&other, "caprover-a -- inspect", false);
    for arg in [
        "deploy -a private",
        "deploy -a private extra",
        "deployx",
        "inspect",
    ] {
        assert_eq!(
            admin(json!({"op":"status"}))["audit"]
                .as_array()
                .unwrap()
                .last()
                .unwrap()["result"],
            "deny"
        );
        signed(&other, &format!("caprover-a -- {arg}"), false);
    }
    assert_eq!(
        admin(json!({"op":"simulate","template":a,"npub":q,"args":["deploy -a","web"]}))["decision"],
        "deny"
    );
    assert_ne!(prepare("list")["tags"], prepare("list")["tags"]);
    signed(&pair, "list", true);
    signed(&pair, "list", true);
    signed(&other, "caprover-b -- inspect", false);
    signed(&pair, "caprover-a -- deploy -a private", false);
    signed(&pair, "caprover-b -- inspect extra", false);
    signed(&pair, "caprover-a -- fail", false);
    cli("list", "", false);
    let rows = signed(&other, "list", true);
    assert_eq!(rows["templates"].as_array().unwrap().len(), 1);
    assert!(!rows.to_string().contains(b));
    signed(&other, "describe caprover-b", false);
    let desc = signed(&pair, "describe caprover-a", true).to_string();
    for s in ["TOKEN", "common", "fixed", "/tmp", p.as_str()] {
        assert!(!desc.contains(s))
    }
    let audit = admin(json!({"op":"status"}))["audit"].to_string();
    assert!(
        !audit.contains("report")
            && !audit.contains("private")
            && !audit.contains("web")
            && audit.contains("failed")
    );
    let ticket = review();
    let old = sign(&pair, &prepare("caprover-a -- list"));
    cli(
        "admin",
        r#"{"op":"put","id":"common","value":"disposable-new"}"#,
        false,
    );
    let slow = "caprover-a -- slow";
    let signed_slow = sign(&pair, &prepare(slow));
    let mut running = Guard(
        Command::new(env!("CARGO_BIN_EXE_nipper"))
            .envs(env.clone())
            .args(slow.split_whitespace())
            .stdin(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    running
        .0
        .stdin
        .take()
        .unwrap()
        .write_all(signed_slow.as_bytes())
        .unwrap();
    let marker = tool.with_extension("started");
    for _ in 0..100 {
        if marker.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(marker.exists());
    let start = std::time::Instant::now();
    let status = admin(json!({"op":"status"}));
    admin(
        json!({"op":"rotate","instance":status["instance"],"id":"common","value":"disposable-new"}),
    );
    assert!(!running.0.wait().unwrap().success());
    assert!(start.elapsed() < std::time::Duration::from_secs(3));
    cli(
        "admin",
        &json!({"op":"apply","review":ticket,"policy":policy}).to_string(),
        false,
    );
    cli("caprover-a -- list", &old, false);
    std::fs::write(&tool, "#!/bin/sh\nexit 0\n").unwrap();
    assert_eq!(simulate("list"), "deny");
    signed(&pair, "describe caprover-a", false);
    admin(json!({"op":"apply","review":review(),"policy":policy}));
    assert_eq!(simulate("list"), "allow");
    std::fs::remove_file(tool).unwrap();
    assert_eq!(simulate("list"), "deny");
    admin(json!({"op":"apply","review":review(),"policy":policy}));
    let empty = json!({"agents":[],"templates":[],"rules":[]});
    let ticket = admin(json!({"op":"review","policy":empty}))["review"].clone();
    admin(json!({"op":"apply","review":ticket,"policy":empty}));
    admin(json!({"op":"remove","id":"common"}));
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
