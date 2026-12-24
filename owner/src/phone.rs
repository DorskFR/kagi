//! Sign-in for an app beside the site: the passkey is used in the browser, a code good once goes to
//! the app, and the app trades it for a login of its own (PKCE, RFC 7636, S256 only).

use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use kagi::Url;

use crate::http::Failure;
use crate::owner::label;
use crate::state::{
	Device, LONGEST_SESSION_SECONDS, SESSION_SECONDS, SLIDE_SECONDS, State, hash, now, token,
};
use crate::{Owner, Store};

const CODE_LIFETIME: Duration = Duration::from_secs(60);
const MAX_CODES: usize = 16;

struct Pending {
	challenge: String,
	name: String,
	session: String,
	since: Instant,
}

/// The open codes, by their hash. Lost at a restart: the person signs in again.
pub(crate) struct Phones {
	callback: Url,
	codes: Mutex<HashMap<String, Pending>>,
}

impl Phones {
	pub(crate) fn new(callback: Url) -> Self {
		Self {
			callback,
			codes: Mutex::default(),
		}
	}

	fn keep(&self, code: String, pending: Pending, now: Instant) -> Result<(), Failure> {
		let mut codes = self.codes.lock().unwrap_or_else(PoisonError::into_inner);
		codes.retain(|_, open| now - open.since < CODE_LIFETIME);
		if codes.len() >= MAX_CODES {
			return Err(Failure::TooMany(CODE_LIFETIME));
		}
		codes.insert(code, pending);
		Ok(())
	}

	fn take(&self, code: &str, now: Instant) -> Option<Pending> {
		let mut codes = self.codes.lock().unwrap_or_else(PoisonError::into_inner);
		codes
			.remove(code)
			.filter(|open| now - open.since < CODE_LIFETIME)
	}
}

/// 32 bytes in base64url, as S256 makes them.
fn is_challenge(challenge: &str) -> bool {
	URL_SAFE_NO_PAD
		.decode(challenge)
		.is_ok_and(|bytes| bytes.len() == 32)
}

impl<S: Store> Owner<S> {
	/// Lets one app sign in through the browser. `callback` is the address that opens it, such as
	/// `myapp://signed-in`; the code is added to it.
	#[must_use]
	pub fn with_app(mut self, callback: Url) -> Self {
		self.phones = Some(Phones::new(callback));
		self
	}

	fn phones(&self) -> Result<&Phones, Failure> {
		self.phones.as_ref().ok_or(Failure::NotFound)
	}

	/// The address that hands the app its code. Needs a sign-in within the last ten minutes.
	pub(crate) async fn start_app(
		&self,
		cookie: Option<&str>,
		challenge: String,
		name: &str,
	) -> Result<String, Failure> {
		let phones = self.phones()?;
		let session = self.recent(cookie).await?;
		if !is_challenge(&challenge) {
			return Err(Failure::Invalid);
		}
		let (code, code_hash) = token()?;
		let since = Instant::now();
		let pending = Pending {
			challenge,
			name: label(name)?,
			session,
			since,
		};
		phones.keep(code_hash, pending, since)?;
		let mut address = phones.callback.clone();
		address.query_pairs_mut().append_pair("code", &code);
		Ok(address.into())
	}

	/// Trades the code for the app's login. A code is gone after its first use, right or wrong.
	pub(crate) async fn finish_app(&self, code: &str, verifier: &str) -> Result<String, Failure> {
		let open = self
			.phones()?
			.take(&hash(code), Instant::now())
			.filter(|open| open.challenge == hash(verifier))
			.ok_or(Failure::Refused)?;
		let (login, token_sha256) = token()?;
		let name = open.name.clone();
		let opened = self
			.store
			.change(move |state| {
				let now = now();
				let Some(passkey) = state.session(&open.session, now).map(|s| s.passkey) else {
					return false;
				};
				state.open_device(open.name, token_sha256, passkey, now);
				true
			})
			.await?;
		if !opened {
			return Err(Failure::Refused);
		}
		tracing::info!(name, "app signed in");
		Ok(login)
	}

	/// Whether an app's login holds. Extends one in use, at most once a day.
	pub(crate) async fn app_holds(&self, login: &str) -> Result<bool, Failure> {
		self.phones()?;
		let (hash, now) = (hash(login), now());
		let state = self.store.read().await?;
		let Some(device) = state.device(&hash, now) else {
			return Ok(false);
		};
		if now < device.last_used_at + SLIDE_SECONDS {
			return Ok(true);
		}
		Ok(self
			.store
			.change(move |state| {
				let mut held = state.devices.iter_mut();
				held.find(|d| d.token_sha256 == hash && d.expires_at > now)
					.map(|d| {
						d.last_used_at = now;
						d.expires_at =
							(now + SESSION_SECONDS).min(d.signed_in_at + LONGEST_SESSION_SECONDS);
					})
					.is_some()
			})
			.await?)
	}

	/// The app signs itself out.
	pub(crate) async fn end_app(&self, login: &str) -> Result<(), Failure> {
		self.phones()?;
		let hash = hash(login);
		// Anyone may ask: only a real login gets as far as a write.
		if self.store.read().await?.device(&hash, now()).is_none() {
			return Ok(());
		}
		Ok(self
			.store
			.change(move |state| state.devices.retain(|d| d.token_sha256 != hash))
			.await?)
	}

	/// The person signs an app out, in the browser. Any session may: it only takes access away.
	pub(crate) async fn remove_app(&self, cookie: Option<&str>, id: u64) -> Result<(), Failure> {
		self.phones()?;
		let session = hash(cookie.ok_or(Failure::Refused)?);
		if self.store.read().await?.session(&session, now()).is_none() {
			return Err(Failure::Refused);
		}
		self.store
			.change(move |state| {
				if state.session(&session, now()).is_none() {
					Err(Failure::Refused)
				} else if state.remove_device(id) {
					Ok(())
				} else {
					Err(Failure::NotFound)
				}
			})
			.await?
	}
}

impl State {
	pub(crate) fn device(&self, token_sha256: &str, now: u64) -> Option<&Device> {
		self.devices
			.iter()
			.find(|d| d.token_sha256 == token_sha256 && d.expires_at > now)
	}

	/// A device that signs in again takes the place of its older login.
	fn open_device(&mut self, name: String, token_sha256: String, passkey: u64, now: u64) {
		self.devices
			.retain(|d| d.expires_at > now && d.name != name);
		if self.devices.len() >= Self::MAX_DEVICES {
			self.devices.sort_by_key(|d| d.last_used_at);
			self.devices
				.drain(..=self.devices.len() - Self::MAX_DEVICES);
		}
		self.last_device += 1;
		self.devices.push(Device {
			id: self.last_device,
			name,
			token_sha256,
			passkey,
			signed_in_at: now,
			last_used_at: now,
			expires_at: now + SESSION_SECONDS,
		});
	}

	pub(crate) fn remove_device(&mut self, id: u64) -> bool {
		let before = self.devices.len();
		self.devices.retain(|d| d.id != id);
		self.devices.len() < before
	}
}
