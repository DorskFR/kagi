use std::net::IpAddr;
use std::time::{Duration, UNIX_EPOCH};

use kagi::{
	Account, AndroidApp, CredentialStore, Error, Kagi, MemoryCeremonies, Passkey, Proof,
	PublicKeyCredential, RegisterPublicKeyCredential, RegistrationChallenge, Removal, ResidentKey,
	Settings, SignInChallenge, StepUp, StoreError, StoredPasskey, Url, Uuid, derived_handle,
};

use crate::Store;
use crate::http::Failure;
use crate::state::{
	Held, LONGEST_SESSION_SECONDS, SESSION_SECONDS, Session, State, hash, now, seconds, token,
};

const MAX_PASSKEYS: usize = 20;
const NAME_LENGTH: usize = 64;
/// A session in use is extended once it has lost a day.
const SLIDE_SECONDS: u64 = 24 * 60 * 60;

/// Passkey sign-in for the one person an app belongs to.
pub struct Owner<S> {
	pub(crate) app: String,
	pub(crate) origin: String,
	pub(crate) store: S,
	/// The body of `/.well-known/assetlinks.json`, when an Android app may use the passkeys.
	pub(crate) asset_links: Option<String>,
	kagi: Kagi<()>,
	handle: Uuid,
}

/// What lets a request add a passkey. Checked at the start, and again in the change that stores
/// the passkey.
#[derive(Debug, Clone)]
pub(crate) enum Grant {
	Link(String),
	Session(String),
}

impl Grant {
	fn binding(&self) -> String {
		match self {
			Self::Link(hash) => format!("link:{hash}"),
			Self::Session(hash) => format!("session:{hash}"),
		}
	}

	fn holds(&self, state: &State, now: u64) -> bool {
		match self {
			Self::Link(hash) => state.link_open(hash, now),
			Self::Session(hash) => state.session(hash, now).is_some(),
		}
	}
}

/// The part of the store the ceremonies need. Adding and removing need checks kagi cannot make,
/// so they never go through here.
struct Credentials<'a, S> {
	store: &'a S,
	handle: Uuid,
}

fn stored(held: Held) -> StoredPasskey<(), u64> {
	StoredPasskey {
		id: held.id,
		user: (),
		passkey: held.passkey,
	}
}

impl<S: Store> CredentialStore for Credentials<'_, S> {
	type User = ();
	type PasskeyId = u64;
	type Error = StoreError;

	fn user_handle(&self, (): &()) -> Uuid {
		self.handle
	}

	async fn passkeys(&self, (): &()) -> Result<Vec<StoredPasskey<(), u64>>, StoreError> {
		Ok(self
			.store
			.read()
			.await?
			.passkeys
			.into_iter()
			.map(stored)
			.collect())
	}

	async fn find(&self, id: &[u8]) -> Result<Option<StoredPasskey<(), u64>>, StoreError> {
		let held = self.store.read().await?.passkeys;
		Ok(held
			.into_iter()
			.find(|held| held.passkey.cred_id().as_slice() == id)
			.map(stored))
	}

	async fn add(&self, (): &(), _: &Passkey, _: &str) -> Result<u64, StoreError> {
		Err("a passkey is only added by its grant".into())
	}

	async fn update(&self, id: &u64, passkey: &Passkey) -> Result<(), StoreError> {
		let (id, passkey) = (*id, passkey.clone());
		self.store
			.change(move |state| {
				if let Some(held) = state.passkeys.iter_mut().find(|held| held.id == id) {
					held.passkey = passkey;
				}
			})
			.await
	}

	async fn remove(&self, (): &(), _: &u64, _: bool) -> Result<Removal, StoreError> {
		Err("a passkey is only removed by a recent session".into())
	}
}

fn label(name: &str) -> Result<String, Failure> {
	let name = name.trim();
	let fits = (1..=NAME_LENGTH).contains(&name.chars().count());
	if fits && !name.chars().any(char::is_control) {
		Ok(name.to_owned())
	} else {
		Err(Failure::Invalid)
	}
}

impl<S: Store> Owner<S> {
	/// `app` names the app in the passkey dialog and its cookie: lowercase ASCII letters, digits
	/// and dashes. `url` is where the app is opened.
	pub fn new(app: &str, url: &Url, store: S) -> Result<Self, Error> {
		Self::with_android_apps(app, url, &[], store)
	}

	/// [`Owner::new`] for a site whose Android apps may use its passkeys too, see
	/// [`kagi::parse_android_apps`].
	pub fn with_android_apps(
		app: &str,
		url: &Url,
		android_apps: &[AndroidApp],
		store: S,
	) -> Result<Self, Error> {
		let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
		if app.is_empty() || !app.chars().all(plain) {
			return Err(Error::Config(format!("{app:?} is no app name")));
		}
		// Sign-in names nobody, so no decoy is ever made: the key need not outlive the process
		let (key, _) = token().map_err(Error::Store)?;
		let certificates: Vec<_> = android_apps.iter().map(|app| *app.certificate()).collect();
		let settings = Settings {
			android_apps: &certificates,
			resident_key: ResidentKey::Required,
			..Settings::new(url, app, key.as_bytes())
		};
		Ok(Self {
			app: app.to_owned(),
			origin: url.origin().ascii_serialization(),
			store,
			asset_links: (!android_apps.is_empty())
				.then(|| kagi::asset_links(android_apps).to_string()),
			kagi: Kagi::new(settings, MemoryCeremonies::default())?,
			handle: derived_handle("kagi-owner", app.as_bytes()),
		})
	}

	fn credentials(&self) -> Credentials<'_, S> {
		Credentials {
			store: &self.store,
			handle: self.handle,
		}
	}

	/// The state and, when the token opens one, the session's hash. Extends a session in use;
	/// true when it did.
	pub(crate) async fn current(
		&self,
		cookie: Option<&str>,
	) -> Result<(State, Option<String>, bool), Failure> {
		let state = self.store.read().await?;
		let (hash, now) = (cookie.map(hash), now());
		let Some(hash) = hash.filter(|hash| state.session(hash, now).is_some()) else {
			return Ok((state, None, false));
		};
		let until = move |s: &Session| {
			(now + SESSION_SECONDS).min(s.signed_in_at + LONGEST_SESSION_SECONDS)
		};
		let slides = |s: &Session| until(s) > s.expires_at + SLIDE_SECONDS;
		if !state.session(&hash, now).is_some_and(slides) {
			return Ok((state, Some(hash), false));
		}
		let same = hash.clone();
		let state = self
			.store
			.change(move |state| {
				let mut open = state.sessions.iter_mut();
				let open = open.find(|s| s.token_sha256 == same && s.expires_at > now);
				if let Some(session) = open {
					session.expires_at = until(session);
				}
				state.clone()
			})
			.await?;
		let still = state.session(&hash, now).is_some();
		Ok((state, still.then_some(hash), still))
	}

	/// The session's hash, when its person signed in within the last ten minutes.
	async fn recent(&self, cookie: Option<&str>) -> Result<String, Failure> {
		let state = self.store.read().await?;
		let hash = hash(cookie.ok_or(Failure::Refused)?);
		let session = state.session(&hash, now()).ok_or(Failure::Refused)?;
		self.fresh(session.signed_in_at)?;
		Ok(hash)
	}

	fn fresh(&self, signed_in_at: u64) -> Result<(), StepUp> {
		self.kagi
			.recent_sign_in(Some(UNIX_EPOCH + Duration::from_secs(signed_in_at)))
	}

	pub(crate) async fn start_sign_in(
		&self,
		address: Option<IpAddr>,
	) -> Result<SignInChallenge, Failure> {
		Ok(self.kagi.start_discoverable(address, false).await?)
	}

	/// Signs in and returns the cookie's token. `previous` ends.
	pub(crate) async fn finish_sign_in(
		&self,
		ceremony: &str,
		credential: &PublicKeyCredential,
		previous: Option<&str>,
	) -> Result<String, Failure> {
		let signed_in = self
			.kagi
			.finish_sign_in(&self.credentials(), ceremony, credential)
			.await?;
		let (token, new) = token()?;
		let previous = previous.map(hash);
		let (passkey, at) = (signed_in.passkey, seconds(signed_in.at));
		let opened = self
			.store
			.change(move |state| {
				state
					.sessions
					.retain(|s| Some(&s.token_sha256) != previous.as_ref());
				state.open_session(new, passkey, at)
			})
			.await?;
		if !opened {
			return Err(Failure::Refused);
		}
		tracing::info!(passkey, "signed in with a passkey");
		Ok(token)
	}

	pub(crate) async fn sign_out(&self, cookie: &str) -> Result<(), Failure> {
		let hash = hash(cookie);
		if self.store.read().await?.session(&hash, now()).is_none() {
			return Ok(());
		}
		Ok(self
			.store
			.change(move |s| s.sessions.retain(|s| s.token_sha256 != hash))
			.await?)
	}

	pub(crate) async fn check_link(&self, token: &str) -> Result<(), Failure> {
		self.link(token).await.map(drop)
	}

	pub(crate) async fn link(&self, token: &str) -> Result<Grant, Failure> {
		let grant = Grant::Link(hash(token));
		if grant.holds(&self.store.read().await?, now()) {
			Ok(grant)
		} else {
			Err(Failure::Refused)
		}
	}

	pub(crate) async fn session(&self, cookie: Option<&str>) -> Result<Grant, Failure> {
		self.recent(cookie).await.map(Grant::Session)
	}

	pub(crate) async fn start_adding(
		&self,
		grant: &Grant,
		name: &str,
		address: Option<IpAddr>,
	) -> Result<RegistrationChallenge, Failure> {
		let name = label(name)?;
		room_for(&self.store.read().await?, &name)?;
		let account = Account {
			user: (),
			name: &self.app,
			display_name: &self.app,
		};
		let binding = grant.binding();
		let proof = Proof::Grant {
			grant: binding.clone(),
		};
		Ok(self
			.kagi
			.start_registration_with(
				&self.credentials(),
				account,
				proof,
				&binding,
				address,
				&name,
			)
			.await?)
	}

	pub(crate) async fn finish_adding(
		&self,
		grant: Grant,
		ceremony: &str,
		credential: &RegisterPublicKeyCredential,
	) -> Result<(), Failure> {
		let enrolment = self
			.kagi
			.finish_enrolment(&self.credentials(), ceremony, &grant.binding(), credential)
			.await?;
		let name = enrolment.data.ok_or(Failure::Invalid)?;
		let by = if matches!(grant, Grant::Link(_)) {
			"link"
		} else {
			"session"
		};
		let id = self
			.store
			.change(move |state| {
				let now = now();
				if !grant.holds(state, now) {
					return Err(Failure::Refused);
				}
				room_for(state, &name)?;
				let id = enrolment.passkey.cred_id();
				if state
					.passkeys
					.iter()
					.any(|held| held.passkey.cred_id() == id)
				{
					return Err(Failure::Added);
				}
				state.link = None;
				state.last_id += 1;
				state.passkeys.push(Held {
					id: state.last_id,
					name,
					passkey: enrolment.passkey,
					created_at: now,
					last_used_at: None,
				});
				Ok(state.last_id)
			})
			.await??;
		tracing::info!(passkey = id, by, "passkey added");
		Ok(())
	}

	pub(crate) async fn remove(&self, cookie: Option<&str>, id: u64) -> Result<(), Failure> {
		let session = Grant::Session(self.recent(cookie).await?);
		self.store
			.change(move |state| {
				if !session.holds(state, now()) {
					return Err(Failure::Refused);
				}
				if state.remove(id) {
					Ok(())
				} else {
					Err(Failure::NotFound)
				}
			})
			.await??;
		tracing::info!(passkey = id, "passkey removed");
		Ok(())
	}
}

fn room_for(state: &State, name: &str) -> Result<(), Failure> {
	if state.passkeys.len() >= MAX_PASSKEYS {
		return Err(Failure::Full);
	}
	if state.passkeys.iter().any(|held| held.name == name) {
		return Err(Failure::Taken);
	}
	Ok(())
}
