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
    let rest = if prep {
        &a[1..]
    } else {
        ensure!(a.starts_with(&["exec".into(), "--auth-stdin".into()]));
        &a[2..]
    };
    let [flag, id, sep, args @ ..] = rest else {
        anyhow::bail!("usage")
    };
    ensure!(flag == "--credential" && name(id) && sep == "--");
    parse(args)?;
    let instance = serde_json::from_str::<Value>(&request("/instance", "{}", "")?)?["instance"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let body = serde_json::to_string(&Command {
        instance,
        credential: id.clone(),
        args: args.into(),
    })?;
    if prep {
        println!(
            "{}",
            json!({"body":body,"event":{"kind":27235,"created_at":now(),"content":"","tags":tags(body.as_bytes())}})
        )
    } else {
        println!("{}", request("/v1/exec", &body, input()?.trim())?)
    }
    Ok(())
}
fn main() {
    if run().is_err() {
        eprintln!("Nipper refused request or service unavailable. See README for syntax.");
        std::process::exit(1)
    }
}
