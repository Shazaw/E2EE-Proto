use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use base64::{engine::general_purpose, Engine as _};

#[derive(Parser, Debug)]
#[command(name = "client", version, about = "PoC E2EE client")]
struct Args {
    #[arg(long)]
    user: String,
    #[arg(long, default_value = "http://backend:8080")]
    server: String,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand, Debug)]
enum Cmd {
    Register,
    Send { to: String, msg: String },
    Inbox,
    CreateGroup { name: String, members: String },
    FetchWelcome { group: String },
    SendGroup { group: String, msg: String },
}

#[derive(Serialize)]
struct RegisterReq { username: String }
#[derive(Serialize)]
struct SendReq { from: String, to: String, ciphertext_b64: String }
#[derive(Serialize)]
struct CreateGroupReq { creator: String, name: String, members: Vec<String> }
#[derive(Serialize)]
struct WelcomeReq { user: String }
#[derive(Deserialize)]
struct WelcomeResp { token: String }
#[derive(Serialize)]
struct SendGroupReq { from: String, ciphertext_b64: String }

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();
    match args.cmd {
        Cmd::Register => {
            let body = RegisterReq { username: args.user.clone() };
            reqwest::Client::new()
                .post(format!("{}/register", args.server))
                .json(&body).send().await?.error_for_status()?;
            println!("registered {}", args.user);
        }
        Cmd::Send { to, msg } => {
            let ct = encrypt_for_user(&to, msg.as_bytes());
            let body = SendReq {
                from: args.user.clone(),
                to,
                ciphertext_b64: general_purpose::STANDARD.encode(ct),
            };
            reqwest::Client::new()
                .post(format!("{}/send", args.server))
                .json(&body).send().await?.error_for_status()?;
            println!("sent");
        }
        Cmd::Inbox => {
            let items: Vec<String> = reqwest::Client::new()
                .get(format!("{}/inbox/{}", args.server, args.user))
                .send().await?.error_for_status()?.json().await?;

            for (i, b64) in items.iter().enumerate() {
                let raw = general_purpose::STANDARD.decode(b64)?;
                if raw.starts_with(b"DM:") {
                    let ct = &raw[3..];
                    let pt = decrypt_for_user(&args.user, ct);
                    println!("[{}] {}", i + 1, String::from_utf8_lossy(&pt));
                } else if raw.starts_with(b"G:") {
                    if let Some(pos) = raw[2..].iter().position(|&b| b == b':') {
                        let group_name = String::from_utf8_lossy(&raw[2..2 + pos]).to_string();
                        let ct = &raw[2 + pos + 1..];
                        let pt = decrypt_for_group(&group_name, ct);
                        println!("[{}] [group {}] {}", i + 1, group_name, String::from_utf8_lossy(&pt));
                    } else {
                        println!("[{}] [group ?] <malformed>", i + 1);
                    }
                } else {
                    let pt = decrypt_for_user(&args.user, &raw);
                    println!("[{}] {}", i + 1, String::from_utf8_lossy(&pt));
                }
            }
        }
        Cmd::CreateGroup { name, members } => {
            let list: Vec<String> = members.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            let body = CreateGroupReq { creator: args.user.clone(), name: name.clone(), members: list };
            reqwest::Client::new()
                .post(format!("{}/groups", args.server))
                .json(&body).send().await?.error_for_status()?;
            println!("group created: {}", name);
        }
        Cmd::FetchWelcome { group } => {
            let body = WelcomeReq { user: args.user.clone() };
            let resp: WelcomeResp = reqwest::Client::new()
                .post(format!("{}/groups/{}/welcome", args.server, group))
                .json(&body).send().await?.error_for_status()?.json().await?;
            println!("welcome token: {}", resp.token);
        }
        Cmd::SendGroup { group, msg } => {
            let ct = encrypt_for_group(&group, msg.as_bytes());
            let body = SendGroupReq {
                from: args.user.clone(),
                ciphertext_b64: general_purpose::STANDARD.encode(ct),
            };
            reqwest::Client::new()
                .post(format!("{}/groups/{}/send", args.server, group))
                .json(&body).send().await?.error_for_status()?;
            println!("group message sent");
        }
    }
    Ok(())
}

// ===== demo crypto (NOT for production) =====

fn user_key(user: &str) -> [u8; 32] {
    let hash = blake3::hash(user.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(hash.as_bytes());
    out
}
fn group_key(group: &str) -> [u8; 32] { user_key(group) }

fn encrypt_for_user(user: &str, pt: &[u8]) -> Vec<u8> { xor_stream(&user_key(user), pt) }
fn decrypt_for_user(user: &str, ct: &[u8]) -> Vec<u8> { xor_stream(&user_key(user), ct) }
fn encrypt_for_group(group: &str, pt: &[u8]) -> Vec<u8> { xor_stream(&group_key(group), pt) }
fn decrypt_for_group(group: &str, ct: &[u8]) -> Vec<u8> { xor_stream(&group_key(group), ct) }

// XOR BLAKE3-derived keystream (demo only)
fn xor_stream(key: &[u8; 32], data: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; data.len()];
    let mut counter: u64 = 0;
    let mut pos = 0usize;
    while pos < data.len() {
        let block = blake3::keyed_hash(key, &counter.to_le_bytes());
        let mut ks = block.as_bytes().to_vec();
        if pos + ks.len() > out.len() { ks.truncate(out.len() - pos); }
        for (i, b) in ks.iter().enumerate() { out[pos + i] = data[pos + i] ^ b; }
        pos += ks.len();
        counter += 1;
    }
    out
}
