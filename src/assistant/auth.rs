use super::provider::{self, DISCOVERY, ISSUER, ProviderError, RESOURCE, TOKEN};
use anyhow::{Context, Result, anyhow, bail, ensure};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as BASE64};
use open_gdu::model::now;
use reqwest::{Client, Url};
use ring::{
    digest,
    rand::{SecureRandom, SystemRandom},
    signature,
};
use security_framework::{
    base,
    os::macos::keychain::SecKeychain,
    passwords::{self, PasswordOptions},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    fs::{File, OpenOptions},
    io::{self, Read},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::timeout,
};

const REGISTRATIONS: &str = "chatgpt-registrations.json";
const MAX_ACCOUNTS: usize = 16;
const MAX_REGISTRATION_BYTES: usize = 128 << 10;
const DYNAMIC: &str = "dynamic_agent_client";
const CALLBACK: &str = "/auth/callback";
const SCOPES: &str =
    "openid profile email offline_access resource.invoke chatgpt.tokens.use.direct";

const DAY: i64 = 86_400;
const SESSION_DAYS: i64 = 60;
const REFRESH_DAYS: i64 = 30;
const ITEM_NOT_FOUND: i32 = -25300; // errSecItemNotFound
#[derive(Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Vault {
    host: String,
    pub accounts: Vec<Account>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    active: Option<String>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    pub client_id: String,
    subject: String,
    pub email: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    session_started: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_id: Option<String>,
    #[serde(skip)]
    pub tokens: Option<Tokens>,
}

#[derive(Serialize, Deserialize)]
pub struct Tokens {
    started_at: i64,
    renewed_at: i64,
    access: String,
    refresh: String,
    id: String,
    scope: String,
    expires_at: i64,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
    refresh_token: String,
    #[serde(default)]
    id_token: Option<String>,
    token_type: String,
    expires_in: i64,
    scope: Option<String>,
}

impl Tokens {
    fn from_response(response: TokenResponse, previous: Option<&Tokens>) -> Result<Self> {
        let scope = response
            .scope
            .or_else(|| previous.map(|old| old.scope.clone()))
            .unwrap_or_default();
        ensure!(
            ["resource.invoke", "chatgpt.tokens.use.direct"]
                .iter()
                .all(|required| scope
                    .split_ascii_whitespace()
                    .any(|scope| scope == *required)),
            "ChatGPT plan usage was not granted. Allow plan usage when connecting your account."
        );
        ensure!(
            response.token_type.eq_ignore_ascii_case("bearer")
                && (1..=86_400).contains(&response.expires_in)
                && !response.access_token.is_empty()
                && !response.refresh_token.is_empty()
                && response.access_token.bytes().all(|b| b.is_ascii_graphic())
                && response.refresh_token.bytes().all(|b| b.is_ascii_graphic()),
            "OpenAI returned an invalid token response"
        );
        let id = previous
            .map(|old| old.id.clone())
            .or(response.id_token)
            .context("Sign-in returned no ID token")?;
        let received = now();
        Ok(Self {
            started_at: previous.map_or(received, |old| old.started_at),
            renewed_at: received,
            access: response.access_token,
            refresh: response.refresh_token,
            id,
            scope,
            expires_at: received.saturating_add(response.expires_in),
        })
    }
    fn renewable(&self, started: Option<i64>, clock: i64) -> bool {
        started == Some(self.started_at)
            && self.started_at <= self.renewed_at
            && self.renewed_at <= clock
            && clock < self.started_at.saturating_add(SESSION_DAYS * DAY)
            && clock < self.renewed_at.saturating_add(REFRESH_DAYS * DAY)
    }
}

// The assistant worker serializes all login Keychain calls. A denied operation
// must return to the assistant without asking for the user's login password.
fn quiet_keychain<T>(call: impl FnOnce() -> base::Result<T>) -> base::Result<T> {
    let _guard = if SecKeychain::user_interaction_allowed()? {
        Some(SecKeychain::disable_user_interaction()?)
    } else {
        None
    };
    call()
}

impl Account {
    fn keychain(&self, host: &str) -> PasswordOptions {
        let mut identity = format!("{}:{}", self.client_id, self.subject);
        if let Some(id) = &self.key_id {
            identity.push_str(":session:");
            identity.push_str(id);
        }
        let mut key =
            PasswordOptions::new_generic_password(&format!("Open-GDU ChatGPT {host}"), &identity);
        key.set_access_synchronized(Some(false));
        key
    }

    fn store_tokens(&self, host: &str, tokens: &Tokens) -> Result<()> {
        let data = serde_json::to_vec(tokens)?;
        quiet_keychain(|| passwords::set_generic_password_options(&data, self.keychain(host)))
            .context("Unlock the macOS login keychain to remember this ChatGPT connection")
    }

    fn forget_tokens(&self, host: &str) -> Result<()> {
        match quiet_keychain(|| passwords::delete_generic_password_options(self.keychain(host))) {
            Err(e) if e.code() == ITEM_NOT_FOUND => Ok(()),
            result => {
                result.context("Could not clear the remembered ChatGPT connection from Keychain")
            }
        }
    }
}

pub fn lock() -> Result<File> {
    let path = open_gdu::history::data_dir()?;
    std::fs::create_dir_all(&path)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path.join("assistant.lock"))?;
    ensure_private(&file)?;
    // The descriptor stays open while this worker owns the session.
    ensure!(
        unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0,
        "ChatGPT is open in another Open-GDU window. Close that window and try again."
    );
    Ok(file)
}

fn ensure_private(file: &File) -> Result<()> {
    let metadata = file.metadata()?;
    ensure!(
        metadata.is_file()
            && metadata.nlink() == 1
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o077 == 0,
        "ChatGPT registration and lock files require private, user-owned files"
    );
    Ok(())
}

fn valid_host_id(host: &str) -> bool {
    host.strip_prefix("urn:uuid:").is_some_and(|id| {
        id.len() == 36
            && id.bytes().enumerate().all(|(index, byte)| {
                if matches!(index, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    byte.is_ascii_hexdigit()
                }
            })
    })
}

fn valid_client_id(id: &str) -> bool {
    id.starts_with("oaiapp_")
        && id.len() <= 250
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn valid_email_hint(email: &str) -> bool {
    !email.is_empty() && email.len() <= 320 && !email.chars().any(char::is_control)
}

impl Vault {
    pub fn registered() -> bool {
        open_gdu::history::data_dir().is_ok_and(|dir| dir.join(REGISTRATIONS).is_file())
    }

    pub fn session_remaining(&self) -> Option<Duration> {
        let deadline = self
            .accounts
            .iter()
            .filter_map(|account| {
                let tokens = account.tokens.as_ref()?;
                Some(
                    tokens
                        .started_at
                        .saturating_add(SESSION_DAYS * DAY)
                        .min(tokens.renewed_at.saturating_add(REFRESH_DAYS * DAY)),
                )
            })
            .min()?;
        Some(Duration::from_secs(
            deadline.saturating_sub(now()).max(0) as u64
        ))
    }

    pub fn load() -> Result<Self> {
        Self::read(&open_gdu::history::data_dir()?.join(REGISTRATIONS))
            .context("Could not load local ChatGPT registrations")
    }

    fn read(path: &Path) -> Result<Self> {
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path)
        {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(error.into()),
        };
        ensure_private(&file)?;
        let mut bytes = Vec::new();
        file.take(MAX_REGISTRATION_BYTES as u64 + 1)
            .read_to_end(&mut bytes)?;
        ensure!(
            bytes.len() <= MAX_REGISTRATION_BYTES,
            "ChatGPT registrations are too large"
        );
        let registered: Self = serde_json::from_slice(&bytes)?;
        let mut clients = HashSet::new();
        ensure!(
            valid_host_id(&registered.host)
                && registered.accounts.len() <= MAX_ACCOUNTS
                && registered.accounts.iter().all(|account| {
                    valid_client_id(&account.client_id)
                        && clients.insert(&account.client_id)
                        && account.key_id.as_deref().is_none_or(|id| {
                            id.len() == 22
                                && id
                                    .bytes()
                                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
                        })
                        && !account.subject.is_empty()
                        && account.subject.len() <= 512
                        && account.email.as_deref().is_none_or(valid_email_hint)
                }),
            "Invalid ChatGPT registration"
        );
        Ok(registered)
    }

    pub fn restore(&mut self) -> Result<()> {
        let mut changed = false;
        for account in &mut self.accounts {
            if account.session_started.is_none() {
                continue;
            }
            account.tokens = None;
            match quiet_keychain(|| passwords::generic_password(account.keychain(&self.host))) {
                Ok(bytes) => {
                    let tokens: Tokens = serde_json::from_slice(&bytes)
                        .context("Invalid ChatGPT Keychain record")?;
                    if tokens.renewable(account.session_started, now()) {
                        account.tokens = Some(tokens);
                        continue;
                    }
                    account.forget_tokens(&self.host)?;
                }
                // Interaction required or ACL denied. Keep the saved registration
                // for a later unlocked launch or an explicit browser reconnect.
                Err(e) if matches!(e.code(), -25308 | -25293 | -128) => continue,
                Err(e) if e.code() == ITEM_NOT_FOUND => {}
                Err(e) => {
                    return Err(e).context(
                        "Unlock your login keychain, then reopen the assistant to reconnect",
                    );
                }
            }
            account.tokens = None;
            account.session_started = None;
            changed = true;
        }
        if self.active.is_some() && self.account().is_none_or(|a| a.session_started.is_none()) {
            self.active = None;
            changed = true;
        }
        if changed {
            self.save()?;
        }
        Ok(())
    }

    fn forget(&mut self, index: usize) -> Result<()> {
        let account = &mut self.accounts[index];
        account.tokens = None;
        account.session_started = None;
        self.active = None;
        let removed = account.forget_tokens(&self.host);
        self.save()?;
        removed
    }

    fn save(&self) -> Result<()> {
        open_gdu::history::write(REGISTRATIONS, self)
            .context("Could not save local ChatGPT registrations")
    }

    pub fn account(&self) -> Option<&Account> {
        let id = self.active.as_deref()?;
        self.accounts.iter().find(|a| a.client_id == id)
    }

    pub fn use_account(&mut self, id: &str) -> Result<()> {
        ensure!(
            self.accounts
                .iter()
                .any(|a| a.client_id == id && a.tokens.is_some()),
            "Choose a connected ChatGPT account."
        );
        self.active = Some(id.into());
        self.save()
    }

    pub async fn connect(&mut self, client: &Client, saved: Option<&str>) -> Result<()> {
        if self.host.is_empty() {
            let mut id = random::<16>()?;
            id[6] = (id[6] & 0x0f) | 0x40;
            id[8] = (id[8] & 0x3f) | 0x80;
            let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
            self.host = format!(
                "urn:uuid:{}-{}-{}-{}-{}",
                &hex[..8],
                &hex[8..12],
                &hex[12..16],
                &hex[16..20],
                &hex[20..]
            );
            if let Err(error) = self.save() {
                self.host.clear();
                return Err(error);
            }
        }
        if saved.is_none() {
            ensure!(
                self.accounts.len() < MAX_ACCOUNTS,
                "This installation has reached its saved account limit."
            );
        }
        let account = saved
            .map(|id| {
                self.accounts
                    .iter()
                    .find(|a| a.client_id == id)
                    .context("Unknown saved account")
            })
            .transpose()?;
        let expected_subject = account.map(|a| a.subject.clone());
        let pending_id = account.map_or(DYNAMIC, |a| &a.client_id);
        let listener = TcpListener::bind(("127.0.0.1", 0)).await?;
        let redirect = format!("http://{}{CALLBACK}", listener.local_addr()?);
        let state = BASE64.encode(random::<32>()?);
        let nonce = BASE64.encode(random::<32>()?);
        let verifier = BASE64.encode(random::<32>()?);
        let challenge = BASE64.encode(digest::digest(&digest::SHA256, verifier.as_bytes()));
        let mut browser = Url::parse("https://auth.openai.com/api/accounts/authorize")?;
        {
            let mut query = browser.query_pairs_mut();
            query.extend_pairs([
                ("client_id", pending_id),
                ("ext_agent_host_id", &self.host),
                ("redirect_uri", &redirect),
                ("response_type", "code"),
                ("resource", RESOURCE),
                ("scope", SCOPES),
                ("state", &state),
                ("nonce", &nonce),
                ("code_challenge_method", "S256"),
                ("code_challenge", &challenge),
            ]);
            if let Some(account) = account {
                if let Some(tokens) = &account.tokens {
                    query.append_pair("id_token_hint", &tokens.id);
                }
                if let Some(email) = &account.email {
                    query.append_pair("login_hint", email);
                }
            } else {
                query.append_pair("agent_name_hint", "open-gdu");
            }
        }
        open_browser(browser.as_str())?;
        let code = timeout(
            Duration::from_secs(300),
            wait_for_code(listener, &state, saved),
        )
        .await
        .context("ChatGPT sign-in timed out. Start a new sign-in.")??;
        let response: TokenResponse = provider::decode(
            client
                .post(TOKEN)
                .form(&[
                    ("grant_type", "authorization_code"),
                    ("client_id", code.client_id.as_str()),
                    ("code", code.code.as_str()),
                    ("code_verifier", &verifier),
                    ("resource", RESOURCE),
                    ("redirect_uri", &redirect),
                ])
                .send()
                .await?,
        )
        .await?;
        let tokens = Tokens::from_response(response, None)?;
        let keys: Keys = provider::decode(
            client
                .get("https://auth.openai.com/.well-known/jwks.json")
                .send()
                .await?,
        )
        .await?;
        let identity = verify_id(&tokens.id, &keys, &code.client_id, &nonce, now())?;
        ensure!(
            expected_subject.is_none_or(|subject| subject == identity.sub),
            "ChatGPT returned a different account. Add it as a new account."
        );
        let registration = Account {
            client_id: code.client_id.clone(),
            subject: identity.sub,
            email: identity.email.filter(|email| valid_email_hint(email)),
            key_id: Some(BASE64.encode(random::<16>()?)),
            session_started: Some(tokens.started_at),
            tokens: Some(tokens),
        };
        let index = self
            .accounts
            .iter()
            .position(|a| a.client_id == code.client_id);
        ensure!(
            index.is_none_or(|i| self.accounts[i].subject == registration.subject),
            "ChatGPT returned a conflicting registration."
        );
        registration.store_tokens(
            &self.host,
            registration.tokens.as_ref().expect("validated sign-in"),
        )?;
        let previous_active = self.active.replace(code.client_id.clone());
        let old = if let Some(i) = index {
            Some(std::mem::replace(&mut self.accounts[i], registration))
        } else {
            self.accounts.push(registration);
            None
        };
        if let Err(error) = self.save() {
            self.active = previous_active;
            let current = &self.accounts[index.unwrap_or(self.accounts.len() - 1)];
            let removed = current.forget_tokens(&self.host);
            if let Some((i, old)) = index.zip(old) {
                self.accounts[i] = old;
            } else {
                self.accounts.pop();
            }
            removed.context("Could not remove the uncommitted ChatGPT Keychain record")?;
            return Err(error);
        }
        if let Some(old) = old {
            // An earlier installation may own this entry. Its ACL remains intact.
            let _ = old.forget_tokens(&self.host);
        }
        Ok(())
    }

    pub async fn access(&mut self, client: &Client, force: bool) -> Result<String> {
        let Some(i) = self
            .active
            .as_ref()
            .and_then(|id| self.accounts.iter().position(|a| &a.client_id == id))
        else {
            bail!("Connect a ChatGPT account first.");
        };
        let account = &self.accounts[i];
        let tokens = account
            .tokens
            .as_ref()
            .context("This ChatGPT account needs to sign in again.")?;
        if !tokens.renewable(account.session_started, now()) {
            self.forget(i)?;
            bail!("Your remembered ChatGPT connection expired. Sign in again.");
        }
        if !force && tokens.expires_at > now() + 60 {
            return Ok(tokens.access.clone());
        }
        let result = provider::decode::<TokenResponse>(
            client
                .post(TOKEN)
                .form(&[
                    ("grant_type", "refresh_token"),
                    ("client_id", account.client_id.as_str()),
                    ("refresh_token", tokens.refresh.as_str()),
                    ("resource", RESOURCE),
                ])
                .send()
                .await?,
        )
        .await;
        let response = match result {
            Ok(response) => response,
            Err(error) => {
                if error.downcast_ref::<ProviderError>().is_some_and(|e| {
                    matches!(
                        e.code.as_str(),
                        "invalid_grant"
                            | "invalid_refresh_token"
                            | "token_expired"
                            | "refresh_token_expired"
                            | "refresh_token_invalidated"
                            | "refresh_token_reused"
                    )
                }) {
                    self.forget(i)?;
                }
                return Err(error);
            }
        };
        let refreshed = Tokens::from_response(response, Some(tokens))?;
        let access = refreshed.access.clone();
        if let Err(error) = account.store_tokens(&self.host, &refreshed) {
            // The provider has consumed the old refresh token. Do not replay it after a restart.
            self.forget(i)?;
            return Err(error).context("Reconnect ChatGPT to renew this session");
        }
        self.accounts[i].tokens = Some(refreshed);
        Ok(access)
    }

    pub async fn sign_out(&mut self, client: &Client) -> Result<()> {
        let Some(i) = self
            .active
            .as_ref()
            .and_then(|id| self.accounts.iter().position(|a| &a.client_id == id))
        else {
            return Ok(());
        };
        let tokens = self.accounts[i].tokens.take();
        let cleared = self.forget(i);
        let revoked = match tokens {
            Some(tokens) => revoke(client, &self.accounts[i].client_id, &tokens.refresh)
                .await
                .is_ok(),
            None => true,
        };
        cleared?;
        ensure!(
            revoked,
            "Signed out locally. Remote revocation could not be confirmed. Disconnect Open-GDU in ChatGPT Settings."
        );
        Ok(())
    }
}

async fn revoke(client: &Client, id: &str, refresh: &str) -> Result<()> {
    #[derive(Deserialize)]
    struct Discovery {
        issuer: String,
        revocation_endpoint: String,
    }
    let discovery: Discovery = provider::decode(client.get(DISCOVERY).send().await?).await?;
    ensure!(
        discovery.issuer == ISSUER
            && discovery.revocation_endpoint.as_str()
                == "https://auth.openai.com/api/accounts/oauth/revoke",
        "OpenAI returned an unexpected revocation endpoint"
    );
    let mut last = None;
    for i in 0..2 {
        let attempt = timeout(Duration::from_secs(8), async {
            provider::check_status(
                client
                    .post(discovery.revocation_endpoint.clone())
                    .form(&[
                        ("token", refresh),
                        ("token_type_hint", "refresh_token"),
                        ("client_id", id),
                    ])
                    .send()
                    .await?,
            )
            .await
        })
        .await;
        match attempt {
            Ok(Ok(())) => return Ok(()),
            Ok(Err(error)) => last = Some(error),
            Err(error) => last = Some(error.into()),
        }
        if i == 0 {
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
    }
    Err(last.unwrap_or_else(|| anyhow!("Session revocation failed")))
}

fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| anyhow!("Secure randomness unavailable"))?;
    Ok(bytes)
}

pub fn open_browser(url: &str) -> Result<()> {
    use objc2_app_kit::NSWorkspace;
    use objc2_foundation::{NSString, NSURL};
    let url = NSURL::URLWithString(&NSString::from_str(url)).context("Cannot open the browser")?;
    ensure!(
        NSWorkspace::sharedWorkspace().openURL(&url),
        "Cannot open the default browser"
    );
    Ok(())
}

struct Code {
    client_id: String,
    code: String,
}

#[derive(Debug, PartialEq, Eq)]
enum CallbackError {
    Unrelated,
    Invalid,
    Declined,
}

fn callback(
    line: &str,
    state: &str,
    saved: Option<&str>,
) -> std::result::Result<Code, CallbackError> {
    let target = line
        .strip_prefix("GET ")
        .and_then(|line| line.split_once(' '))
        .and_then(|(target, version)| matches!(version, "HTTP/1.0" | "HTTP/1.1").then_some(target))
        .filter(|target| target.starts_with("/auth/callback?"))
        .ok_or(CallbackError::Unrelated)?;
    let target =
        Url::parse(&format!("http://127.0.0.1{target}")).map_err(|_| CallbackError::Unrelated)?;
    let mut query = HashMap::new();
    for (key, value) in target.query_pairs() {
        if query.insert(key, value).is_some() {
            return Err(CallbackError::Unrelated);
        }
    }
    if !query.get("state").is_some_and(|v| v == state) {
        return Err(CallbackError::Unrelated);
    }
    if query.contains_key("error") {
        return Err(CallbackError::Declined);
    }
    let code = query
        .get("code")
        .filter(|v| !v.is_empty() && v.len() <= 4096)
        .ok_or(CallbackError::Invalid)?;
    let returned = query.get("client_id").map(|v| v.as_ref());
    let client_id = match (returned, saved) {
        (Some(returned), Some(saved)) if returned != saved => return Err(CallbackError::Invalid),
        (Some(returned), _) => returned,
        (None, Some(saved)) => saved,
        _ => return Err(CallbackError::Invalid),
    };
    if !valid_client_id(client_id) {
        return Err(CallbackError::Invalid);
    }
    Ok(Code {
        client_id: client_id.into(),
        code: code.to_string(),
    })
}

async fn request_line(stream: &mut TcpStream) -> Result<String> {
    let mut buffer = [0; 8192];
    let mut end = 0;
    loop {
        let n = stream.read(&mut buffer[end..]).await?;
        ensure!(n != 0, "Callback ended");
        end += n;
        if buffer[..end].windows(4).any(|w| w == b"\r\n\r\n") {
            let line = buffer[..end]
                .iter()
                .position(|b| *b == b'\r')
                .context("Malformed callback")?;
            return Ok(std::str::from_utf8(&buffer[..line])?.into());
        }
        ensure!(
            end < buffer.len(),
            "Callback header exceeded the size limit"
        );
    }
}

async fn wait_for_code(listener: TcpListener, state: &str, saved: Option<&str>) -> Result<Code> {
    loop {
        let (mut socket, _) = listener.accept().await?;
        let result = timeout(Duration::from_secs(2), request_line(&mut socket))
            .await
            .ok()
            .and_then(Result::ok)
            .map_or(Err(CallbackError::Unrelated), |line| {
                callback(&line, state, saved)
            });
        let (status, body) = match &result {
            Ok(_) => (
                "200 OK",
                "Return to Open-GDU to finish connecting your ChatGPT account.",
            ),
            Err(_) => (
                "400 Bad Request",
                "Open-GDU could not accept this sign-in response. Return to the app.",
            ),
        };
        let reply = format!(
            "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nCache-Control: no-store\r\nReferrer-Policy: no-referrer\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let _ = timeout(Duration::from_secs(1), socket.write_all(reply.as_bytes())).await;
        match result {
            Ok(code) => return Ok(code),
            Err(CallbackError::Declined) => {
                bail!("ChatGPT sign-in or plan usage permission was declined.")
            }
            Err(CallbackError::Invalid) => {
                bail!("ChatGPT returned an incomplete or mismatched registration.")
            }
            Err(CallbackError::Unrelated) => continue,
        }
    }
}

#[derive(Deserialize)]
struct Keys {
    keys: Vec<Key>,
}
#[derive(Deserialize)]
struct Key {
    kid: String,
    kty: String,
    alg: String,
    n: String,
    e: String,
}
#[derive(Deserialize)]
struct IdHeader {
    kid: String,
    alg: String,
}
#[derive(Deserialize)]
struct Identity {
    iss: String,
    aud: serde_json::Value,
    #[serde(default)]
    azp: Option<String>,
    exp: i64,
    iat: i64,
    nonce: String,
    sub: String,
    #[serde(default)]
    email: Option<String>,
}

fn verify_id(
    token: &str,
    keys: &Keys,
    audience: &str,
    nonce: &str,
    clock: i64,
) -> Result<Identity> {
    ensure!(token.len() <= 32 << 10, "OpenAI ID token is too large");
    let (signed, sig) = token.rsplit_once('.').context("Invalid OpenAI ID token")?;
    let (header, payload) = signed.split_once('.').context("Invalid OpenAI ID token")?;
    let header: IdHeader = serde_json::from_slice(&BASE64.decode(header)?)?;
    ensure!(
        header.alg == "RS256",
        "Unsupported OpenAI ID-token signature algorithm"
    );
    let key = keys
        .keys
        .iter()
        .find(|key| key.kid == header.kid && key.alg == "RS256" && key.kty == "RSA")
        .context("OpenAI signing key not found")?;
    signature::RsaPublicKeyComponents {
        n: BASE64.decode(&key.n)?,
        e: BASE64.decode(&key.e)?,
    }
    .verify(
        &signature::RSA_PKCS1_2048_8192_SHA256,
        signed.as_bytes(),
        &BASE64.decode(sig)?,
    )
    .map_err(|_| anyhow!("OpenAI ID-token signature did not validate"))?;
    let identity: Identity = serde_json::from_slice(&BASE64.decode(payload)?)?;
    validate_claims(&identity, audience, nonce, clock)?;
    Ok(identity)
}

fn validate_claims(identity: &Identity, audience: &str, nonce: &str, clock: i64) -> Result<()> {
    let valid_audience = identity.aud.as_str() == Some(audience)
        || identity.aud.as_array().is_some_and(|a| {
            a.iter().any(|v| v.as_str() == Some(audience))
                && (a.len() == 1 || identity.azp.as_deref() == Some(audience))
        });
    ensure!(
        valid_audience
            && identity.azp.as_deref().is_none_or(|p| p == audience)
            && identity.iss == ISSUER
            && identity.exp > clock - 30
            && identity.iat <= clock + 30
            && identity.nonce == nonce
            && !identity.sub.is_empty()
            && identity.sub.len() <= 512,
        "OpenAI ID-token identity, audience, expiration or nonce did not validate"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn registration_file_excludes_credentials_and_accepts_older_registrations() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(REGISTRATIONS);
        assert!(Vault::read(&path).unwrap().accounts.is_empty());
        let host = "urn:uuid:4af515f1-1622-47e1-ba7e-98bc21d5e373";
        let vault = Vault {
            host: host.into(),
            active: Some("oaiapp_test".into()),
            accounts: vec![Account {
                client_id: "oaiapp_test".into(),
                subject: "fixture-subject".into(),
                email: Some("fixture@example.invalid".into()),
                key_id: None,
                session_started: Some(1000),
                tokens: Some(Tokens {
                    started_at: 1000,
                    renewed_at: 1000,
                    access: "fixture-access".into(),
                    refresh: "fixture-refresh".into(),
                    id: "fixture-id".into(),
                    scope: SCOPES.into(),
                    expires_at: 4_000,
                }),
            }],
        };
        let bytes = serde_json::to_vec(&vault).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&bytes).unwrap(),
            serde_json::json!({"host": host, "active":"oaiapp_test", "accounts": [{"client_id":"oaiapp_test", "subject":"fixture-subject", "email":"fixture@example.invalid","session_started":1000}]})
        );
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap()
            .write_all(&bytes)
            .unwrap();
        let saved = Vault::read(&path).unwrap();
        assert_eq!(saved.host, host);
        assert_eq!(saved.accounts[0].client_id, "oaiapp_test");
        assert_eq!(saved.accounts[0].subject, "fixture-subject");
        assert!(saved.accounts[0].tokens.is_none());
        assert!(saved.account().unwrap().tokens.is_none());
        let mut legacy = serde_json::to_value(&vault).unwrap();
        legacy.as_object_mut().unwrap().remove("active");
        legacy["accounts"][0]
            .as_object_mut()
            .unwrap()
            .remove("session_started");
        std::fs::write(&path, serde_json::to_vec(&legacy).unwrap()).unwrap();
        let legacy = Vault::read(&path).unwrap();
        assert!(legacy.active.is_none() && legacy.accounts[0].session_started.is_none());
        assert_eq!(
            callback(
                "GET /auth/callback?state=fresh&code=fixture HTTP/1.1",
                "fresh",
                Some(&saved.accounts[0].client_id)
            )
            .unwrap()
            .client_id,
            "oaiapp_test"
        );
    }

    #[test]
    fn local_registrations_reject_links_and_shared_permissions() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join(REGISTRATIONS);
        let other = directory.path().join("link");
        let bytes = br#"{"host":"urn:uuid:4af515f1-1622-47e1-ba7e-98bc21d5e373","accounts":[]}"#;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap()
            .write_all(bytes)
            .unwrap();
        std::os::unix::fs::symlink(&path, &other).unwrap();
        assert!(Vault::read(&other).is_err());
        std::fs::remove_file(&other).unwrap();
        std::fs::hard_link(&path, &other).unwrap();
        assert!(Vault::read(&path).is_err());
        std::fs::remove_file(&other).unwrap();
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(Vault::read(&path).is_err());
    }

    #[test]
    fn callback_requires_state_and_binds_returning_client() {
        let line = "GET /auth/callback?code=abc&state=state&client_id=oaiapp_test HTTP/1.1";
        assert_eq!(
            callback(line, "state", None).unwrap().client_id,
            "oaiapp_test"
        );
        assert!(matches!(
            callback(line, "different", None),
            Err(CallbackError::Unrelated)
        ));
        assert!(matches!(
            callback(line, "state", Some("oaiapp_other")),
            Err(CallbackError::Invalid)
        ));
        assert!(matches!(
            callback(
                "GET /auth/callback?code=abc&state=state HTTP/1.1",
                "state",
                None
            ),
            Err(CallbackError::Invalid)
        ));
        assert!(matches!(
            callback(
                "GET /auth/callback?error=access_denied&state=state HTTP/1.1",
                "state",
                None
            ),
            Err(CallbackError::Declined)
        ));
    }

    #[test]
    fn identity_checks_fail_closed() {
        let mut identity = Identity {
            iss: ISSUER.into(),
            aud: "oaiapp_test".into(),
            azp: None,
            exp: 100,
            iat: 1,
            nonce: "request".into(),
            sub: "subject".into(),
            email: None,
        };
        assert!(validate_claims(&identity, "oaiapp_test", "request", 50).is_ok());
        assert!(validate_claims(&identity, "oaiapp_wrong", "request", 50).is_err());
        assert!(validate_claims(&identity, "oaiapp_test", "wrong", 50).is_err());
        assert!(validate_claims(&identity, "oaiapp_test", "request", 200).is_err());
        identity.iss = "https://example.invalid".into();
        assert!(validate_claims(&identity, "oaiapp_test", "request", 50).is_err());
    }

    #[test]
    fn validates_signature_and_rejects_a_changed_signed_payload() {
        // Public RSA modulus and JWT signed by a discarded synthetic test key.
        let key = Key { kid: "synthetic-fixture".into(), kty: "RSA".into(), alg: "RS256".into(),
            n: "3ymii-Hp-uDRS1oxy5sFK5tob7F8GVD4iWLRCJ4LeabbCunjHOm-FsizPLleaPRBM7o_eUL8LA--uXxwLXFlM_F0-PwEa-L3rR2T2pRAXebtSWMz-0FrKSQvKs2D-7l0TxD-RoM9lEsCgC2rJa-3HQWcgdyIYeiBT390b3Sk4th7v9tAxNZQLR7GfYWVBzF_1QcyYJoezH0NrHHcVFK3WR1Hq_G2f0B2UNnZAIAsBOQ-KUKuvrK4oIUV099ei7LPmlDbr2IGUKxqHeAm9QmfXlioM34TqlsMigCbrFv54NaovhUwySKs-4lFJgio8QyZnHvjwJ0cDWOQW-_HFYcP3Q".into(), e: "AQAB".into() };
        let keys = Keys { keys: vec![key] };
        let token = [
            "eyJhbGciOiJSUzI1NiIsImtpZCI6InN5bnRoZXRpYy1maXh0dXJlIn0",
            "eyJpc3MiOiJodHRwczovL2F1dGgub3BlbmFpLmNvbSIsImF1ZCI6Im9haWFwcF9maXh0dXJlIiwiZXhwIjoxMDAsImlhdCI6MSwibm9uY2UiOiJmaXh0dXJlIiwic3ViIjoic3ludGhldGljLWZpeHR1cmUifQ",
            "uW1bmXkr6A4x7SwBC_Nd9JJ8T02HG2IoRpCWYw4DzwT4QAwaba5gsXGMlPALcCLzxK825J4qBTRR2iFVd5ltngsNQ_Nea_J4_HdAlmazh2ABCiV1p5IxC7RXhQr7Dgky2OjlXePTNQx6zrJQbHZDjkm8zxPwZFNEsVhf1p3ATTUB4J13hcJ4Q9nrlAmuvRftXpTdfUfnI5o8KEMcpCFVmExuZAtOWTbl0nQCRk2VOaQ6hpC2lBC6Bdda_cWpymgOcbfHdYt7O7LVT2znQl9BhqnLoZUUS-Slyzs0Tq14BBgY5Hn3svfQPKpd5puxF_MKWSXBD9myRx7fkljEvijk6A",
        ].join(".");
        let account = verify_id(&token, &keys, "oaiapp_fixture", "fixture", 30).unwrap();
        assert_eq!(account.sub, "synthetic-fixture");
        let (header, rest) = token.split_once('.').unwrap();
        let (body, sig) = rest.rsplit_once('.').unwrap();
        let mut body = BASE64.decode(body).unwrap();
        let end = body.len() - 5;
        body[end] ^= 1;
        let changed = format!("{header}.{}.{sig}", BASE64.encode(body));
        assert!(verify_id(&changed, &keys, "oaiapp_fixture", "fixture", 30).is_err());
    }

    #[test]
    fn renewal_is_per_registration_and_keeps_the_original_sixty_day_deadline() {
        let start = 1_800_000_000;
        let mut tokens = Tokens {
            started_at: start,
            renewed_at: start,
            expires_at: start + 3600,
            access: "fixture-access".into(),
            refresh: "fixture-refresh".into(),
            id: "fixture-id".into(),
            scope: SCOPES.into(),
        };
        assert!(tokens.renewable(Some(start), start + 29 * DAY));
        assert!(!tokens.renewable(Some(start), start + 30 * DAY));
        assert!(!tokens.renewable(Some(start + 1), start + 2));
        assert!(!tokens.renewable(Some(start), start - 1));
        tokens.renewed_at = start + 44 * DAY;
        assert!(tokens.renewable(Some(start), start + 59 * DAY));
        assert!(!tokens.renewable(Some(start), start + 60 * DAY));
        let rotated = Tokens::from_response(
            TokenResponse {
                access_token: "new-access".into(),
                refresh_token: "new-refresh".into(),
                id_token: None,
                token_type: "Bearer".into(),
                expires_in: 3600,
                scope: None,
            },
            Some(&tokens),
        )
        .unwrap();
        assert_eq!(rotated.started_at, start);
        assert_eq!(rotated.refresh, "new-refresh");
    }

    #[test]
    fn keychain_calls_are_silent_and_restore_prior_interaction_state() {
        let before = SecKeychain::user_interaction_allowed().unwrap();
        let result = quiet_keychain(|| {
            assert!(!SecKeychain::user_interaction_allowed()?);
            quiet_keychain(|| Err::<(), _>(base::Error::from_code(-25308)))
        });
        assert_eq!(result.unwrap_err().code(), -25308);
        assert_eq!(SecKeychain::user_interaction_allowed().unwrap(), before);
    }

    #[test]
    #[ignore = "uses a disposable synthetic item owned by the security tool"]
    fn inaccessible_legacy_credential_does_not_prompt_or_block_a_new_session() {
        let dir = open_gdu::history::data_dir().unwrap();
        assert!(dir.starts_with("/private/tmp") && dir.join("keychain-fixture").is_file());
        let mut vault = Vault::load().unwrap();
        assert!(vault.host.starts_with("urn:uuid:cdfa3102-346f-4f01-803c-"));
        assert_eq!(vault.accounts.len(), 1);
        assert_eq!(vault.accounts[0].client_id, "oaiapp_acl_fixture");
        assert_eq!(vault.accounts[0].subject, "synthetic-only");
        assert!(vault.accounts[0].key_id.is_none());
        let initial = std::fs::read(dir.join(REGISTRATIONS)).unwrap();
        let error =
            quiet_keychain(|| passwords::generic_password(vault.accounts[0].keychain(&vault.host)))
                .unwrap_err();
        assert!(matches!(error.code(), -25308 | -25293 | -128), "{error}");
        vault.restore().unwrap();
        assert!(vault.accounts[0].tokens.is_none());
        assert_eq!(std::fs::read(dir.join(REGISTRATIONS)).unwrap(), initial);

        let account = &mut vault.accounts[0];
        let start = now();
        account.key_id = Some(BASE64.encode(random::<16>().unwrap()));
        account.session_started = Some(start);
        let tokens = Tokens {
            started_at: start,
            renewed_at: start,
            expires_at: start + 3600,
            scope: SCOPES.into(),
            access: "synthetic".into(),
            refresh: "synthetic".into(),
            id: "synthetic".into(),
        };
        account.store_tokens(&vault.host, &tokens).unwrap();
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            vault.save().unwrap();
            let mut reopened = Vault::load().unwrap();
            reopened.restore().unwrap();
            assert!(reopened.account().unwrap().tokens.is_some());
        }));
        vault.forget(0).unwrap();
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic);
        }
    }

    #[test]
    #[ignore = "writes one random synthetic Keychain record; requires an empty temporary Open-GDU profile"]
    fn remembers_rotated_credentials_across_worker_restarts_and_forgets_on_logout() {
        let dir = open_gdu::history::data_dir().unwrap();
        assert!(dir.starts_with("/private/tmp") && dir.join("keychain-fixture").is_file());
        assert!(!dir.join(REGISTRATIONS).exists());
        let host = format!(
            "urn:uuid:cdfa3102-346f-4f01-803c-{:012x}",
            u32::from_be_bytes(random::<4>().unwrap())
        );
        let id = "oaiapp_keychain_fixture";
        let start = now();
        let account = Account {
            client_id: id.into(),
            subject: "synthetic-only".into(),
            email: None,
            key_id: None,
            session_started: Some(start),
            tokens: None,
        };
        let mut tokens = Tokens {
            started_at: start,
            renewed_at: start,
            expires_at: start + 3600,
            scope: SCOPES.into(),
            access: "fixture-access".into(),
            refresh: "fixture-first".into(),
            id: "fixture-identity".into(),
        };
        account.store_tokens(&host, &tokens).unwrap();
        let mut vault = Vault {
            host,
            accounts: vec![account],
            active: Some(id.into()),
        };
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            vault.save().unwrap();
            let mut reopened = Vault::load().unwrap();
            reopened.restore().unwrap();
            assert_eq!(
                reopened.account().unwrap().tokens.as_ref().unwrap().refresh,
                "fixture-first"
            );
            tokens.refresh = "fixture-rotated".into();
            reopened
                .account()
                .unwrap()
                .store_tokens(&reopened.host, &tokens)
                .unwrap();
            let mut next = Vault::load().unwrap();
            next.restore().unwrap();
            assert_eq!(
                next.account().unwrap().tokens.as_ref().unwrap().refresh,
                "fixture-rotated"
            );
            assert!(
                !std::fs::read_to_string(dir.join(REGISTRATIONS))
                    .unwrap()
                    .contains("fixture-rotated")
            );
            assert!(
                next.session_remaining()
                    .is_some_and(|wait| wait > Duration::from_secs(29 * DAY as u64))
            );
            tokens.started_at = start - SESSION_DAYS * DAY;
            tokens.renewed_at = start - DAY;
            next.accounts[0].session_started = Some(tokens.started_at);
            next.accounts[0].store_tokens(&next.host, &tokens).unwrap();
            next.restore().unwrap();
            assert!(next.account().is_none());
            assert!(next.accounts[0].tokens.is_none());
            assert!(next.session_remaining().is_none());
        }));
        vault.forget(0).unwrap();
        assert_eq!(
            passwords::generic_password(vault.accounts[0].keychain(&vault.host))
                .unwrap_err()
                .code(),
            ITEM_NOT_FOUND
        );
        let mut signed_out = Vault::load().unwrap();
        signed_out.restore().unwrap();
        assert!(signed_out.account().is_none() && signed_out.accounts[0].tokens.is_none());
        if let Err(panic) = outcome {
            std::panic::resume_unwind(panic);
        }
    }

    #[test]
    fn token_without_plan_permission_is_rejected() {
        let token = |scope: &str| TokenResponse {
            access_token: "synthetic-access".into(),
            refresh_token: "synthetic-refresh".into(),
            id_token: Some("synthetic-id".into()),
            token_type: "Bearer".into(),
            expires_in: 3600,
            scope: Some(scope.into()),
        };
        assert!(Tokens::from_response(token("openid profile resource.invoke"), None).is_err());
        let allowed = Tokens::from_response(token(SCOPES), None).unwrap();
        let mut refresh = token(SCOPES);
        refresh.scope = None;
        refresh.id_token = None;
        assert!(Tokens::from_response(refresh, Some(&allowed)).is_ok());
    }
}
