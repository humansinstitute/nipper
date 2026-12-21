use anyhow::{Result, ensure};
use nipper::*;
use serde_json::{Value, json};
use std::io::Read;
fn input() -> Result<String> {
    let mut s = String::new();
    std::io::stdin()
        .take((LIMIT + 1) as u64)
        .read_to_string(&mut s)?;
    ensure!(s.len() <= LIMIT);
    Ok(s)
}
fn run() -> Result<()> {
    let a: Vec<_> = std::env::args().skip(1).collect();
    if a == ["admin"] {
        println!("{}", admin(&input()?)?);
        return Ok(());
    }
    let prep = a.first().is_some_and(|x| x == "prepare");
    let operation = match &a[usize::from(prep)..] {
        [x] if x == "list" => Operation::List {},
        [x, id] if x == "describe" && name(id) => Operation::Describe {
            template: id.clone(),
        },
        [id, sep, args @ ..] if name(id) && sep == "--" && valid_args(args) => Operation::Run {
            template: id.clone(),
            args: args.into(),
        },
        _ => anyhow::bail!("usage"),
    };
    let instance = serde_json::from_str::<Value>(&request("/instance", "{}", "")?)?["instance"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let body = serde_json::to_string(&Command {
        instance,
        operation,
    })?;
    if prep {
        use chacha20poly1305::{AeadCore, XChaCha20Poly1305, aead::OsRng};
        let mut signed = tags(body.as_bytes());
        signed.as_array_mut().unwrap().push(json!([
            "nonce",
            hex::encode(XChaCha20Poly1305::generate_nonce(&mut OsRng))
        ]));
        println!(
            "{}",
            json!({"body":body,"event":{"kind":27235,"created_at":now(),"content":"","tags":signed}})
        )
    } else {
        let response: Value = serde_json::from_str(&request("/v1/exec", &body, input()?.trim())?)?;
        println!("{response}");
        if let Some(code) = response["exit"].as_u64().filter(|c| *c != 0) {
            std::process::exit(code as i32)
        }
    }
    Ok(())
}
fn main() {
    if run().is_err() {
        eprintln!("Nipper refused request or service unavailable. See README for syntax.");
        std::process::exit(1)
    }
}
