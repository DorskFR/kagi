use std::sync::{Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use kagi::{Passkey, StoreError};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub(crate) const LINK_SECONDS: u64 = 24 * 60 * 60;
pub(crate) const SESSION_SECONDS: u64 = 30 * 24 * 60 * 60;
/// However much it is used, a session ends this long after its sign-in.
pub(crate) const LONGEST_SESSION_SECONDS: u64 = 180 * 24 * 60 * 60;
/// A login in use is extended once it has lost a day.
pub(crate) const SLIDE_SECONDS: u64 = 24 * 60 * 60;
const MAX_SESSIONS: usize = 50;

/// Everything there is to keep, as one small document. The app stores it and never reads into it.
/// Tokens are kept as their SHA-256 only.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
	pub(crate) last_id: u64,
	pub(crate) passkeys: Vec<Held>,
	pub(crate) sessions: Vec<Session>,
	pub(crate) link: Option<Link>,
	pub(crate) last_device: u64,
	pub(crate) devices: Vec<Device>,
}

/// An app that signed in through the browser.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Device {
	pub id: u64,
	pub name: String,
	pub token_sha256: String,
	pub passkey: u64,
	pub signed_in_at: u64,
	pub last_used_at: u64,
	pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Held {
	pub id: u64,
	pub name: String,
	pub passkey: Passkey,
	pub created_at: u64,
	pub last_used_at: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Session {
	pub token_sha256: String,
	pub passkey: u64,
	pub signed_in_at: u64,
	pub expires_at: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Link {
	pub token_sha256: String,
	pub expires_at: u64,
}

/// Where the app keeps the [`State`].
pub trait Store: Send + Sync + 'static {
	/// The stored state, or the default one when nothing is stored yet.
	fn read(&self) -> impl Future<Output = Result<State, StoreError>> + Send;

	/// Reads, changes and writes the state as one step: two changes, also from two processes,
	/// must run one after the other, and the change is written before its result is returned.
	fn change<T, F>(&self, change: F) -> impl Future<Output = Result<T, StoreError>> + Send
	where
		T: Send + 'static,
		F: FnOnce(&mut State) -> T + Send + 'static;
}

/// Forgets everything at exit. For tests.
#[derive(Debug, Default)]
pub struct MemoryStore(Mutex<State>);

impl Store for MemoryStore {
	async fn read(&self) -> Result<State, StoreError> {
		Ok(self
			.0
			.lock()
			.unwrap_or_else(PoisonError::into_inner)
			.clone())
	}

	async fn change<T, F>(&self, change: F) -> Result<T, StoreError>
	where
		T: Send + 'static,
		F: FnOnce(&mut State) -> T + Send + 'static,
	{
		Ok(change(
			&mut self.0.lock().unwrap_or_else(PoisonError::into_inner),
		))
	}
}

impl State {
	pub(crate) const MAX_DEVICES: usize = 20;

	pub(crate) fn session(&self, token_sha256: &str, now: u64) -> Option<&Session> {
		self.sessions
			.iter()
			.find(|s| s.token_sha256 == token_sha256 && s.expires_at > now)
	}

	pub(crate) fn link_open(&self, token_sha256: &str, now: u64) -> bool {
		self.link
			.as_ref()
			.is_some_and(|l| l.token_sha256 == token_sha256 && l.expires_at > now)
	}

	/// Opens a session for a passkey that still exists.
	pub(crate) fn open_session(&mut self, token_sha256: String, passkey: u64, now: u64) -> bool {
		let Some(held) = self.passkeys.iter_mut().find(|held| held.id == passkey) else {
			return false;
		};
		held.last_used_at = Some(now);
		self.sessions.retain(|s| s.expires_at > now);
		if self.sessions.len() >= MAX_SESSIONS {
			self.sessions.sort_by_key(|s| s.signed_in_at);
			self.sessions.drain(..=self.sessions.len() - MAX_SESSIONS);
		}
		self.sessions.push(Session {
			token_sha256,
			passkey,
			signed_in_at: now,
			expires_at: now + SESSION_SECONDS,
		});
		true
	}

	/// Removes a passkey with the sessions and apps it signed in.
	pub(crate) fn remove(&mut self, passkey: u64) -> bool {
		let before = self.passkeys.len();
		self.passkeys.retain(|held| held.id != passkey);
		self.sessions.retain(|s| s.passkey != passkey);
		self.devices.retain(|d| d.passkey != passkey);
		self.passkeys.len() < before
	}
}

pub(crate) fn seconds(at: SystemTime) -> u64 {
	at.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

pub(crate) fn now() -> u64 {
	seconds(SystemTime::now())
}

/// 32 random bytes for a cookie or a link, with the hash that is kept of them.
pub(crate) fn token() -> Result<(String, String), StoreError> {
	let mut bytes = [0u8; 32];
	getrandom::fill(&mut bytes).map_err(|e| format!("no randomness: {e}"))?;
	let token = URL_SAFE_NO_PAD.encode(bytes);
	let hash = hash(&token);
	Ok((token, hash))
}

pub(crate) fn hash(token: &str) -> String {
	URL_SAFE_NO_PAD.encode(Sha256::digest(token.as_bytes()))
}
