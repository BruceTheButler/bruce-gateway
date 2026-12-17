use crate::auth::{self, AccountSecret};
use reqwest::{Client, Url};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub authorization_url: String,
    pub token_url: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    #[serde(default)]
    pub authorization_params: BTreeMap<String, String>,
}

pub fn schema() -> Value {
    json!({"type":"object","additionalProperties":false,
        "required":["authorization_url","token_url","client_id","scopes"],
        "properties":{
            "authorization_url":{"type":"string"},
            "token_url":{"type":"string"},
            "client_id":{"type":"string"},
            "scopes":{"type":"array","items":{"type":"string"}},
            "authorization_params":{"type":"object","additionalProperties":{"type":"string"}}
        }
    })
}

pub fn https_url(raw: &str) -> Result<Url, &'static str> {
    let url = Url::parse(raw).map_err(|_| "invalid_https_url")?;
    if url.scheme() != "https"
        || !url.has_host()
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err("invalid_https_url");
    }
    Ok(url)
}

impl Profile {
    pub fn validate(&self) -> Result<(), &'static str> {
        https_url(&self.authorization_url)?;
        https_url(&self.token_url)?;
        if !credential(&self.client_id)
            || self.scopes.iter().any(|scope| !credential(scope))
            || self.authorization_params.iter().any(|(key, value)| {
                !credential(key)
                    || !credential(value)
                    || matches!(
                        key.as_str(),
                        "state"
                            | "client_id"
                            | "client_secret"
                            | "redirect_uri"
                            | "response_type"
                            | "code_challenge"
                            | "code_challenge_method"
                            | "scope"
                    )
            })
        {
            return Err("invalid_oauth_profile");
        }
        Ok(())
    }

    pub fn consent_url(&self, callback: &str, state: &str, challenge: &str) -> Url {
        let mut url = Url::parse(&self.authorization_url).expect("validated authorization URL");
        url.query_pairs_mut()
            .append_pair("client_id", &self.client_id)
            .append_pair("redirect_uri", callback)
            .append_pair("response_type", "code")
            .append_pair("state", state)
            .append_pair("code_challenge", challenge)
            .append_pair("code_challenge_method", "S256")
            .extend_pairs(&self.authorization_params);
        if !self.scopes.is_empty() {
            url.query_pairs_mut()
                .append_pair("scope", &self.scopes.join(" "));
        }
        url
    }
}

pub fn client() -> Result<Client, reqwest::Error> {
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()
}

pub fn credential(value: &str) -> bool {
    !value.is_empty() && value.len() <= 8192 && value.bytes().all(|byte| byte.is_ascii_graphic())
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    token_type: String,
    refresh_token: Option<String>,
    expires_in: Option<u64>,
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    profile: Profile,
    client_secret: String,
    access_token: String,
    refresh_token: Option<String>,
    expires_at: Option<u64>,
}

impl Grant {
    pub fn client_secret_for(self, profile: &Profile) -> Option<String> {
        (self.profile.client_id == profile.client_id
            && self.profile.token_url == profile.token_url
            && self.profile.authorization_url == profile.authorization_url)
            .then_some(self.client_secret)
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

async fn exchange(
    client: &Client,
    profile: &Profile,
    secret: &str,
    fields: &[(&str, &str)],
) -> Result<TokenResponse, &'static str> {
    let form: Vec<_> = fields
        .iter()
        .copied()
        .chain([
            ("client_id", profile.client_id.as_str()),
            ("client_secret", secret),
        ])
        .collect();
    let mut response = client
        .post(&profile.token_url)
        .timeout(Duration::from_secs(8))
        .header("Accept", "application/json")
        .form(&form)
        .send()
        .await
        .map_err(|error| {
            if error.is_timeout() {
                "oauth_token_timeout"
            } else {
                "oauth_token_transport_failed"
            }
        })?;
    let status = response.status();
    let mut body = Vec::new();
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|_| "oauth_token_body_failed")?
    {
        if body.len() + chunk.len() > 64 * 1024 {
            return Err("oauth_token_response_too_large");
        }
        body.extend_from_slice(&chunk);
    }
    let value: Value = serde_json::from_slice(&body).map_err(|_| {
        crate::diagnostics::detail(
            "oauth",
            "token_endpoint",
            "invalid_json",
            format_args!("http_status={}", status.as_u16()),
        );
        "oauth_invalid_token_response"
    })?;
    if value.get("error").is_some() || !status.is_success() {
        let (provider_code, reason) = token_rejection(value["error"].as_str());
        crate::diagnostics::detail(
            "oauth",
            "token_endpoint",
            reason,
            format_args!(
                "http_status={} provider_error={provider_code}",
                status.as_u16()
            ),
        );
        return Err(reason);
    }
    let reply: TokenResponse = serde_json::from_value(value).map_err(|_| {
        crate::diagnostics::detail(
            "oauth",
            "token_endpoint",
            "invalid_token_schema",
            format_args!("http_status={}", status.as_u16()),
        );
        "oauth_invalid_token_response"
    })?;
    if !reply.token_type.eq_ignore_ascii_case("bearer")
        || !credential(&reply.access_token)
        || reply
            .refresh_token
            .as_deref()
            .is_some_and(|token| !credential(token))
    {
        crate::diagnostics::detail(
            "oauth",
            "token_endpoint",
            "invalid_token_fields",
            format_args!("http_status={}", status.as_u16()),
        );
        return Err("oauth_invalid_token_response");
    }
    Ok(reply)
}

fn token_rejection(error: Option<&str>) -> (&'static str, &'static str) {
    match error {
        Some("invalid_grant") => ("invalid_grant", "oauth_reconnect_required"),
        Some("invalid_client") => ("invalid_client", "oauth_invalid_client"),
        Some("incorrect_client_credentials") => {
            ("incorrect_client_credentials", "oauth_invalid_client")
        }
        Some("redirect_uri_mismatch") => ("redirect_uri_mismatch", "oauth_redirect_uri_mismatch"),
        Some("bad_verification_code") => ("bad_verification_code", "oauth_bad_verification_code"),
        Some("unverified_user_email") => ("unverified_user_email", "oauth_unverified_user_email"),
        _ => ("unknown", "oauth_token_rejected"),
    }
}

pub async fn redeem(
    client: &Client,
    profile: Profile,
    client_secret: String,
    callback: &str,
    code: &str,
    verifier: &str,
) -> Result<AccountSecret, &'static str> {
    let reply = exchange(
        client,
        &profile,
        &client_secret,
        &[
            ("grant_type", "authorization_code"),
            ("redirect_uri", callback),
            ("code", code),
            ("code_verifier", verifier),
        ],
    )
    .await?;
    Ok(AccountSecret::OAuth(Grant {
        profile,
        client_secret,
        access_token: reply.access_token,
        refresh_token: reply.refresh_token,
        expires_at: reply
            .expires_in
            .map(|seconds| now().saturating_add(seconds)),
    }))
}

static REFRESH: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

pub async fn access_token(
    db: &crate::Db,
    client: &Client,
    connector: &str,
    endpoint: &str,
    profile: &Profile,
    account: &str,
) -> Result<String, &'static str> {
    let agent = crate::agents::id();
    let read = || {
        auth::account_secret(
            &db.lock().expect("db lock"),
            connector,
            endpoint,
            &agent,
            account,
        )
        .map_err(|_| "oauth_account_lookup_failed")
    };
    let Some(AccountSecret::OAuth(grant)) = read()? else {
        return Err("oauth_account_unavailable");
    };
    if &grant.profile != profile {
        return Err("oauth_profile_changed");
    }
    if grant
        .expires_at
        .is_none_or(|expiry| expiry > now().saturating_add(30))
    {
        return Ok(grant.access_token);
    }
    let _refresh = REFRESH.lock().await;
    let _process_lock = lock_refresh(db).await?;
    let Some(AccountSecret::OAuth(grant)) = read()? else {
        return Err("oauth_account_unavailable");
    };
    if &grant.profile != profile {
        return Err("oauth_profile_changed");
    }
    if grant
        .expires_at
        .is_none_or(|expiry| expiry > now().saturating_add(30))
    {
        return Ok(grant.access_token);
    }
    let refresh = grant
        .refresh_token
        .as_deref()
        .ok_or("oauth_reconnect_required")?;
    let reply = exchange(
        client,
        profile,
        &grant.client_secret,
        &[("grant_type", "refresh_token"), ("refresh_token", refresh)],
    )
    .await?;
    let token = reply.access_token.clone();
    let replacement = Grant {
        profile: grant.profile.clone(),
        client_secret: grant.client_secret.clone(),
        access_token: reply.access_token,
        refresh_token: reply.refresh_token.or_else(|| grant.refresh_token.clone()),
        expires_at: reply
            .expires_in
            .map(|seconds| now().saturating_add(seconds)),
    };
    let changed = auth::replace_account_secret(
        &mut db.lock().expect("db lock"),
        connector,
        endpoint,
        &agent,
        account,
        &AccountSecret::OAuth(grant),
        &AccountSecret::OAuth(replacement),
    )
    .map_err(|_| "oauth_account_save_failed")?;
    if !changed {
        return Err("oauth_account_changed");
    }
    Ok(token)
}

async fn lock_refresh(db: &crate::Db) -> Result<Option<std::fs::File>, &'static str> {
    use std::os::{fd::AsRawFd, unix::fs::OpenOptionsExt};
    let path = db
        .lock()
        .expect("db lock")
        .path()
        .unwrap_or_default()
        .to_owned();
    if path.is_empty() {
        return Ok(None);
    }
    // Gateway agents share the database but have separate processes.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(format!("{path}.oauth-lock"))
        .map_err(|_| "oauth_refresh_lock_failed")?;
    for _ in 0..32 {
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(Some(file));
        }
        if std::io::Error::last_os_error().kind() != std::io::ErrorKind::WouldBlock {
            return Err("oauth_refresh_lock_failed");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Err("oauth_refresh_busy")
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::{AccountAccess, account_access, save_account};
    use axum::{Json, Router, body::Bytes, routing::post};

    #[test]
    fn reconnect_reuses_client_secret_after_scope_change() {
        let profile = Profile {
            authorization_url: "https://login.example/authorize".into(),
            token_url: "https://login.example/token".into(),
            client_id: "fixture-client".into(),
            scopes: vec!["repo".into()],
            authorization_params: BTreeMap::new(),
        };
        let saved_grant = || Grant {
            profile: profile.clone(),
            client_secret: "fixture-secret".into(),
            access_token: "fixture-token".into(),
            refresh_token: None,
            expires_at: None,
        };
        let mut updated = profile.clone();
        updated.scopes.push("read:packages".into());
        assert_eq!(
            saved_grant().client_secret_for(&updated).as_deref(),
            Some("fixture-secret")
        );
        updated.token_url = "https://other.example/token".into();
        assert!(saved_grant().client_secret_for(&updated).is_none());
    }

    #[test]
    fn code_exchange_and_refresh_preserve_the_account() {
        tokio::runtime::Runtime::new().unwrap().block_on(async {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let token_url = format!("http://{}/token", listener.local_addr().unwrap());
            let server = Router::new().route("/token", post(|body: Bytes| async move {
                let form: BTreeMap<String, String> = url_pairs(&body);
                assert_eq!(form["client_id"], "fixture-client");
                assert_eq!(form["client_secret"], "fixture-secret");
                match form["grant_type"].as_str() {
                    "authorization_code" => {
                        assert_eq!(form["code"], "fixture-code");
                        assert_eq!(form["code_verifier"], "fixture-verifier");
                        assert_eq!(form["redirect_uri"], "https://settings.example/settings/oauth/callback");
                        Json(json!({"access_token":"first", "refresh_token":"keep", "expires_in":1, "token_type":"Bearer"}))
                    }
                    "refresh_token" => {
                        assert_eq!(form["refresh_token"], "keep");
                        Json(json!({"access_token":"second", "expires_in":3600, "token_type":"bearer"}))
                    }
                    _ => panic!("unexpected grant"),
                }
            }));
            let task = tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });
            let profile = Profile {
                authorization_url: "https://login.example/authorize".into(), token_url,
                client_id: "fixture-client".into(), scopes: vec!["reports.read".into()],
                authorization_params: BTreeMap::new(),
            };
            let client = Client::builder().no_proxy().build().unwrap();
            let secret = redeem(&client, profile.clone(), "fixture-secret".into(),
                "https://settings.example/settings/oauth/callback", "fixture-code", "fixture-verifier").await.unwrap();
            let db = std::sync::Arc::new(std::sync::Mutex::new(rusqlite::Connection::open_in_memory().unwrap()));
            let endpoint = "https://reports.example/mcp";
            {
                let mut db = db.lock().unwrap();
                crate::init(&db).unwrap();
                save_account(&mut db, "reports", endpoint, &AccountAccess {
                    account: "fixture".into(), label: Some("Fixture".into()), all_agents: false,
                    agents: vec![crate::agents::id()],
                }, Some(&secret)).unwrap();
            }
            for _ in 0..2 {
                assert_eq!(access_token(&db, &client, "reports", endpoint, &profile, "fixture").await.unwrap(), "second");
            }
            let db = db.lock().unwrap();
            assert_eq!(account_access(&db, "reports", endpoint).unwrap().len(), 1);
            let Some(AccountSecret::OAuth(grant)) = auth::account_secret(&db, "reports", endpoint,
                &crate::agents::id(), "fixture").unwrap() else { panic!("missing grant") };
            assert_eq!(grant.refresh_token.as_deref(), Some("keep"));
            task.abort();
        });
    }

    #[tokio::test]
    async fn token_rejection_normalizes_provider_error_without_exposing_response() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let token_url = format!("http://{}/token", listener.local_addr().unwrap());
        let server = Router::new().route(
            "/token",
            post(|| async {
                Json(json!({
                    "error": "incorrect_client_credentials",
                    "error_description": "fixture private response"
                }))
            }),
        );
        let task = tokio::spawn(async move { axum::serve(listener, server).await.unwrap() });
        let profile = Profile {
            authorization_url: "https://login.example/authorize".into(),
            token_url,
            client_id: "fixture-client".into(),
            scopes: vec![],
            authorization_params: BTreeMap::new(),
        };
        let client = Client::builder().no_proxy().build().unwrap();
        let result = crate::diagnostics::TURN
            .scope(42, exchange(&client, &profile, "fixture-secret", &[]))
            .await;
        assert_eq!(result.err(), Some("oauth_invalid_client"));
        assert_eq!(
            token_rejection(Some("fixture-secret")),
            ("unknown", "oauth_token_rejected")
        );
        task.abort();
    }

    #[test]
    fn consent_omits_scope_for_apps_with_provider_defined_permissions() {
        let profile: Profile = serde_json::from_value(serde_json::json!({
            "authorization_url":"https://login.example/authorize",
            "token_url":"https://login.example/token",
            "client_id":"fixture", "scopes":[]
        }))
        .unwrap();
        assert_eq!(profile.validate(), Ok(()));
        let url = profile.consent_url("https://settings.example/callback", "state", "challenge");
        assert!(!url.query_pairs().any(|(key, _)| key == "scope"));
    }

    fn url_pairs(body: &[u8]) -> BTreeMap<String, String> {
        let url = Url::parse(&format!(
            "https://fixture.example/?{}",
            std::str::from_utf8(body).unwrap()
        ))
        .unwrap();
        url.query_pairs().into_owned().collect()
    }
}
