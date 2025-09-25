use axum::{
    extract::{Path, State},
    routing::{get, post},
    Json, Router,
};
use base64::{engine::general_purpose, Engine as _};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::net::TcpListener;
use uuid::Uuid;

#[derive(Clone)]
struct AppState {
    users: Arc<Mutex<HashMap<String, User>>>,
    inboxes: Arc<Mutex<HashMap<String, Vec<Vec<u8>>>>>,
    groups: Arc<Mutex<HashMap<String, Group>>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct User { username: String }

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Group {
    name: String,
    members: Vec<String>,
    welcome_token: String,
}

#[derive(Deserialize)]
struct RegisterReq { username: String }

async fn register(State(state): State<AppState>, Json(req): Json<RegisterReq>) -> Json<String> {
    let mut users = state.users.lock().unwrap();
    let mut inboxes = state.inboxes.lock().unwrap();
    users.insert(req.username.clone(), User { username: req.username.clone() });
    inboxes.entry(req.username).or_default();
    Json("ok".to_string())
}

#[derive(Deserialize)]
struct SendReq { from: String, to: String, ciphertext_b64: String }

async fn send(State(state): State<AppState>, Json(req): Json<SendReq>) -> Json<String> {
    let bytes = general_purpose::STANDARD.decode(req.ciphertext_b64).unwrap_or_default();
    // Tag as direct message: b"DM:" + ciphertext
    let mut wrapped = b"DM:".to_vec();
    wrapped.extend_from_slice(&bytes);
    let mut inboxes = state.inboxes.lock().unwrap();
    inboxes.entry(req.to).or_default().push(wrapped);
    Json("queued".to_string())
}

async fn inbox(State(state): State<AppState>, Path(user): Path<String>) -> Json<Vec<String>> {
    let mut inboxes = state.inboxes.lock().unwrap();
    let list = inboxes.entry(user).or_default();
    let out: Vec<String> = list.drain(..).map(|m| general_purpose::STANDARD.encode(m)).collect();
    Json(out)
}

#[derive(Deserialize)]
struct CreateGroupReq { creator: String, name: String, members: Vec<String> }

async fn create_group(State(state): State<AppState>, Json(req): Json<CreateGroupReq>) -> Json<String> {
    let mut groups = state.groups.lock().unwrap();
    let mut mem = req.members.clone();
    if !mem.contains(&req.creator) { mem.push(req.creator.clone()); }
    let welcome_token = Uuid::new_v4().to_string();
    groups.insert(req.name.clone(), Group { name: req.name.clone(), members: mem, welcome_token });
    Json("created".to_string())
}

#[derive(Deserialize)]
struct WelcomeReq { user: String }

#[derive(Serialize)]
struct WelcomeResp { token: String }

async fn fetch_welcome(State(state): State<AppState>, Path(group): Path<String>, Json(req): Json<WelcomeReq>) -> Json<WelcomeResp> {
    let groups = state.groups.lock().unwrap();
    if let Some(g) = groups.get(&group) {
        if g.members.contains(&req.user) {
            return Json(WelcomeResp { token: g.welcome_token.clone() });
        }
    }
    Json(WelcomeResp { token: "".to_string() })
}

#[derive(Deserialize)]
struct SendGroupReq { from: String, ciphertext_b64: String }

async fn send_group(State(state): State<AppState>, Path(group): Path<String>, Json(req): Json<SendGroupReq>) -> Json<String> {
    // snapshot members
    let members: Vec<String> = {
        let groups = state.groups.lock().unwrap();
        if let Some(g) = groups.get(&group) { g.members.clone() } else { return Json("no such group".to_string()); }
    };

    let bytes = general_purpose::STANDARD.decode(req.ciphertext_b64).unwrap_or_default();
    // Tag as group message: b"G:<group>:" + ciphertext
    let header = format!("G:{}:", group).into_bytes();

    let mut inboxes = state.inboxes.lock().unwrap();
    for m in members {
        let mut wrapped = header.clone();
        wrapped.extend_from_slice(&bytes);
        inboxes.entry(m).or_default().push(wrapped);
    }
    Json("queued".to_string())
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let state = AppState {
        users: Arc::new(Mutex::new(HashMap::new())),
        inboxes: Arc::new(Mutex::new(HashMap::new())),
        groups: Arc::new(Mutex::new(HashMap::new())),
    };

    let app = Router::new()
        .route("/register", post(register))
        .route("/send", post(send))
        .route("/inbox/:user", get(inbox))
        .route("/groups", post(create_group))
        .route("/groups/:name/welcome", post(fetch_welcome))
        .route("/groups/:name/send", post(send_group))
        .with_state(state);

    let listener = tokio::net::TcpListener::bind("0.0.0.0:8080").await?;
    axum::serve(listener, app).await?;
    Ok(())
}
