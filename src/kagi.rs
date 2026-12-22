use std::marker::PhantomData;
use std::net::IpAddr;
use std::time::{Duration, SystemTime};

use serde_json::json;
use webauthn_rs::Webauthn;
use webauthn_rs::prelude::{
	AuthenticationResult, CreationChallengeResponse, Passkey, PublicKeyCredential,
	RegisterPublicKeyCredential, Url, WebauthnError,
};

use crate::ceremony::{Step, digest};
use crate::rp::with_android_apps;
use crate::{
	Ceremony, CeremonyStore, CredentialStore, Decoys, Error, MemoryCeremonies, PasskeyRole, Proof,
	Purpose, Refusal, RegistrationChallenge, Removal, SignInChallenge, StepUp, StoredPasskey,
	normalize,
};

pub const DEFAULT_STEP_UP: Duration = Duration::from_secs(10 * 60);

/// Whether new passkeys are asked to be discoverable, which usernameless and autofill
/// sign-in need.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResidentKey {
	Required,
	Preferred,
	Discouraged,
}

impl ResidentKey {
	const fn as_str(self) -> &'static str {
		match self {
			Self::Required => "required",
			Self::Preferred => "preferred",
			Self::Discouraged => "discouraged",
		}
	}

	fn apply(self, options: &mut CreationChallengeResponse) -> Result<(), Error> {
		if let Some(selection) = options.public_key.authenticator_selection.as_mut() {
			selection.resident_key =
				Some(serde_json::from_value(json!(self.as_str())).map_err(Error::internal)?);
			selection.require_resident_key = self == Self::Required;
		}
		Ok(())
	}
}

#[derive(Debug, Clone, Copy)]
pub struct Settings<'a> {
	pub url: &'a Url,
	/// The RP id when it is not the URL's host: a parent domain of the host, so passkeys
	/// also work on its other subdomains.
	pub rp_id: Option<&'a str>,
	pub rp_name: &'a str,
	/// At least 32 bytes, kept across restarts.
	pub decoy_key: &'a [u8],
	pub step_up: Duration,
	pub resident_key: ResidentKey,
	/// SHA-256 of the signing certificate of each Android app that may use the site's
	/// passkeys. None by default. The site must also name the app in
	/// `/.well-known/assetlinks.json`, or Android offers it no passkey.
	pub android_apps: &'a [[u8; 32]],
}

impl<'a> Settings<'a> {
	pub const fn new(url: &'a Url, rp_name: &'a str, decoy_key: &'a [u8]) -> Self {
		Self {
			url,
			rp_id: None,
			rp_name,
			decoy_key,
			step_up: DEFAULT_STEP_UP,
			resident_key: ResidentKey::Preferred,
			android_apps: &[],
		}
	}
}

/// The account a passkey is created for: `name` and `display_name` are what the
/// authenticator shows.
#[derive(Debug, Clone)]
pub struct Account<'a, U> {
	pub user: U,
	pub name: &'a str,
	pub display_name: &'a str,
}

#[derive(Debug, Clone)]
pub struct Registered<U, P> {
	pub user: U,
	pub passkey: P,
	/// The account had no passkey before. Under `PasskeyRole::ReplacesPassword` this is when
	/// password sign-in ends, together with the sessions it opened.
	pub first: bool,
	/// What the browser said through credProps, unsigned.
	pub discoverable: Option<bool>,
	/// What `start_registration_with` carried.
	pub data: Option<String>,
}

/// A verified passkey for a grant, not stored yet: the app stores it and consumes the grant in
/// one transaction.
#[derive(Debug, Clone)]
pub struct Enrolment<U> {
	pub user: U,
	pub grant: String,
	pub passkey: Passkey,
	pub discoverable: Option<bool>,
	/// What `start_registration_with` carried.
	pub data: Option<String>,
}

/// A verified sign-in. `at` is the assertion time the app keeps on the session it opens and
/// later hands back as `Proof::RecentSignIn`.
#[derive(Debug, Clone)]
pub struct SignedIn<U, P> {
	pub user: U,
	pub passkey: P,
	pub at: SystemTime,
	pub updated: bool,
}

/// A removed passkey: end the sessions it opened.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Removed<P> {
	pub passkey: P,
	pub remaining: usize,
}

/// The relying party with its ceremonies and decoys.
pub struct Kagi<U, S = MemoryCeremonies<U>> {
	webauthn: Webauthn,
	decoys: Decoys,
	ceremonies: S,
	step_up: Duration,
	resident_key: ResidentKey,
	user: PhantomData<fn() -> U>,
}

impl<U, S> Kagi<U, S>
where
	U: Clone + PartialEq + Send + Sync + 'static,
	S: CeremonyStore<U>,
{
	pub fn new(settings: Settings<'_>, ceremonies: S) -> Result<Self, Error> {
		Ok(Self {
			webauthn: with_android_apps(
				settings.url,
				settings.rp_id,
				settings.rp_name,
				settings.android_apps,
			)?,
			decoys: Decoys::new(settings.decoy_key)?,
			ceremonies,
			step_up: settings.step_up,
			resident_key: settings.resident_key,
			user: PhantomData,
		})
	}

	pub const fn webauthn(&self) -> &Webauthn {
		&self.webauthn
	}

	pub const fn ceremonies(&self) -> &S {
		&self.ceremonies
	}

	/// Whether an app-guarded action (renaming or removing a passkey, ending sessions) may
	/// run: the session's last human sign-in assertion must lie inside the step-up window.
	pub fn recent_sign_in(&self, signed_in_at: Option<SystemTime>) -> Result<(), StepUp> {
		crate::policy::recent(signed_in_at, SystemTime::now(), self.step_up)
	}

	async fn take(&self, id: &str, purpose: Purpose) -> Result<Step<U>, Error> {
		let ceremony = self.ceremonies.take(id).await?.ok_or(Error::Ceremony)?;
		if ceremony.purpose() != purpose {
			return Err(Error::Purpose);
		}
		Ok(ceremony.step)
	}

	/// Starts adding a passkey to `account`. `binding` ties the ceremony to whatever must
	/// finish it, such as the session or the grant, and is checked again at the finish.
	pub async fn start_registration<C>(
		&self,
		store: &C,
		account: Account<'_, U>,
		proof: Proof,
		binding: &str,
		address: Option<IpAddr>,
	) -> Result<RegistrationChallenge, Error>
	where
		C: CredentialStore<User = U>,
	{
		self.start(store, account, proof, binding, address, None)
			.await
	}

	/// `start_registration` that keeps `data` server side with the ceremony and hands it back
	/// at the finish, such as the passkey's label chosen at the start. Keep it small: it lives
	/// in the ceremony store until the finish.
	pub async fn start_registration_with<C>(
		&self,
		store: &C,
		account: Account<'_, U>,
		proof: Proof,
		binding: &str,
		address: Option<IpAddr>,
		data: &str,
	) -> Result<RegistrationChallenge, Error>
	where
		C: CredentialStore<User = U>,
	{
		self.start(
			store,
			account,
			proof,
			binding,
			address,
			Some(data.to_owned()),
		)
		.await
	}

	async fn start<C>(
		&self,
		store: &C,
		account: Account<'_, U>,
		proof: Proof,
		binding: &str,
		address: Option<IpAddr>,
		data: Option<String>,
	) -> Result<RegistrationChallenge, Error>
	where
		C: CredentialStore<User = U>,
	{
		proof.purpose(SystemTime::now(), self.step_up)?;
		let existing = store.passkeys(&account.user).await.map_err(Error::store)?;
		let exclude = existing
			.iter()
			.map(|stored| stored.passkey.cred_id().clone())
			.collect();
		let (mut options, state) = self.webauthn.start_passkey_registration(
			store.user_handle(&account.user),
			account.name,
			account.display_name,
			Some(exclude),
		)?;
		self.resident_key.apply(&mut options)?;
		let binding = digest(binding.as_bytes());
		let user = account.user;
		let step = match proof {
			Proof::Grant { grant } => Step::Enrol {
				user,
				grant,
				binding,
				state,
				data,
			},
			Proof::RecentSignIn { .. } => Step::Register {
				user,
				binding,
				state,
				data,
			},
		};
		let ceremony = self.ceremonies.begin(address, Ceremony { step }).await?;
		Ok(RegistrationChallenge { ceremony, options })
	}

	/// Finishes a registration started with `Proof::RecentSignIn` and stores the passkey.
	pub async fn finish_registration<C>(
		&self,
		store: &C,
		ceremony: &str,
		binding: &str,
		credential: &RegisterPublicKeyCredential,
		label: &str,
	) -> Result<Registered<U, C::PasskeyId>, Error>
	where
		C: CredentialStore<User = U>,
	{
		self.finish(store, ceremony, binding, credential, Some(label))
			.await
	}

	/// `finish_registration` labelling the passkey with the data its start carried.
	/// A ceremony started without data is refused with `Error::Purpose`.
	pub async fn finish_carried_registration<C>(
		&self,
		store: &C,
		ceremony: &str,
		binding: &str,
		credential: &RegisterPublicKeyCredential,
	) -> Result<Registered<U, C::PasskeyId>, Error>
	where
		C: CredentialStore<User = U>,
	{
		self.finish(store, ceremony, binding, credential, None)
			.await
	}

	async fn finish<C>(
		&self,
		store: &C,
		ceremony: &str,
		binding: &str,
		credential: &RegisterPublicKeyCredential,
		label: Option<&str>,
	) -> Result<Registered<U, C::PasskeyId>, Error>
	where
		C: CredentialStore<User = U>,
	{
		let Step::Register {
			user,
			binding: bound,
			state,
			data,
		} = self.take(ceremony, Purpose::Register).await?
		else {
			return Err(Error::Purpose);
		};
		if bound != digest(binding.as_bytes()) {
			return Err(Error::Binding);
		}
		let label = label.or(data.as_deref()).ok_or(Error::Purpose)?.to_owned();
		let passkey = self
			.webauthn
			.finish_passkey_registration(credential, &state)
			.map_err(|error| rejected(None, Refusal::Webauthn(error)))?;
		let verified = Verified {
			user,
			passkey,
			discoverable: discoverable(credential),
			data,
		};
		add(store, verified, &label).await
	}

	/// Finishes a registration started with `Proof::Grant`. Nothing is stored.
	pub async fn finish_enrolment<C>(
		&self,
		store: &C,
		ceremony: &str,
		binding: &str,
		credential: &RegisterPublicKeyCredential,
	) -> Result<Enrolment<U>, Error>
	where
		C: CredentialStore<User = U>,
	{
		let Step::Enrol {
			user,
			grant,
			binding: bound,
			state,
			data,
		} = self.take(ceremony, Purpose::Enrol).await?
		else {
			return Err(Error::Purpose);
		};
		if bound != digest(binding.as_bytes()) {
			return Err(Error::Binding);
		}
		let passkey = self
			.webauthn
			.finish_passkey_registration(credential, &state)
			.map_err(|error| rejected(None, Refusal::Webauthn(error)))?;
		let verified = Verified {
			user,
			passkey,
			discoverable: discoverable(credential),
			data,
		};
		enrolment(store, verified, grant).await
	}

	/// Starts a username-first sign-in. `user` is who `name` resolves to, if anyone: an
	/// unknown name and a user without passkeys both get the decoy for the name.
	pub async fn start_sign_in<C>(
		&self,
		store: &C,
		name: &str,
		user: Option<&U>,
		address: Option<IpAddr>,
	) -> Result<SignInChallenge, Error>
	where
		C: CredentialStore<User = U>,
	{
		let name = normalize(name);
		let passkeys: Vec<Passkey> = match user {
			Some(user) => store
				.passkeys(user)
				.await
				.map_err(Error::store)?
				.into_iter()
				.map(|stored| stored.passkey)
				.collect(),
			None => Vec::new(),
		};
		let (options, step) = if passkeys.is_empty() {
			let (options, _) = self
				.webauthn
				.start_passkey_authentication(&self.decoys.passkeys(&name)?)?;
			(
				options,
				Step::Named {
					name,
					user: None,
					state: None,
				},
			)
		} else {
			let (options, state) = self.webauthn.start_passkey_authentication(&passkeys)?;
			(
				options,
				Step::Named {
					name,
					user: user.cloned(),
					state: Some(state),
				},
			)
		};
		let ceremony = self.ceremonies.begin(address, Ceremony { step }).await?;
		Ok(SignInChallenge { ceremony, options })
	}

	/// Starts a usernameless sign-in: `conditional` for autofill on the name field, otherwise
	/// the browser's passkey picker.
	pub async fn start_discoverable(
		&self,
		address: Option<IpAddr>,
		conditional: bool,
	) -> Result<SignInChallenge, Error> {
		let (mut options, state) = self.webauthn.start_discoverable_authentication()?;
		if !conditional {
			options.mediation = None;
		}
		let step = Step::Discoverable { state };
		let ceremony = self.ceremonies.begin(address, Ceremony { step }).await?;
		Ok(SignInChallenge { ceremony, options })
	}

	/// Finishes either kind of sign-in and writes the counter and backup flags back.
	pub async fn finish_sign_in<C>(
		&self,
		store: &C,
		ceremony: &str,
		credential: &PublicKeyCredential,
	) -> Result<SignedIn<U, C::PasskeyId>, Error>
	where
		C: CredentialStore<User = U>,
	{
		match self.take(ceremony, Purpose::SignIn).await? {
			Step::Named {
				name,
				user: Some(user),
				state: Some(state),
			} => {
				let unknown = || rejected(Some(name.clone()), Refusal::UnknownCredential);
				let result = self
					.webauthn
					.finish_passkey_authentication(credential, &state)
					.map_err(|error| refused(error, Some(name.clone())))?;
				let stored = store
					.passkeys(&user)
					.await
					.map_err(Error::store)?
					.into_iter()
					.find(|stored| stored.passkey.cred_id() == result.cred_id())
					.ok_or_else(unknown)?;
				write_back(store, stored, &result)
					.await
					.map_err(|error| match error {
						Error::Rejected { reason, .. } => rejected(Some(name.clone()), reason),
						other => other,
					})
			}
			Step::Named { name, .. } => Err(rejected(Some(name), Refusal::NoAccount)),
			Step::Discoverable { state } => {
				let (handle, id) = self
					.webauthn
					.identify_discoverable_authentication(credential)
					.map_err(|error| {
						let reason = match credential.response.user_handle {
							None => Refusal::NoHandle,
							Some(_) => Refusal::Webauthn(error),
						};
						rejected(None, reason)
					})?;
				let stored = store
					.find(id)
					.await
					.map_err(Error::store)?
					.ok_or_else(|| rejected(None, Refusal::UnknownCredential))?;
				if store.user_handle(&stored.user) != handle {
					return Err(rejected(None, Refusal::OtherUser));
				}
				let result = self
					.webauthn
					.finish_discoverable_authentication_v2(credential, state, &stored.passkey)
					.map_err(|error| refused(error, None))?;
				write_back(store, stored, &result).await
			}
			Step::Register { .. } | Step::Enrol { .. } => Err(Error::Purpose),
		}
	}

	/// Removes one of `user`'s passkeys unless it is the last way into the account.
	pub async fn remove<C>(
		&self,
		store: &C,
		user: &U,
		passkey: &C::PasskeyId,
		role: PasskeyRole,
		has_password: bool,
	) -> Result<Removed<C::PasskeyId>, Error>
	where
		C: CredentialStore<User = U>,
	{
		let keep_last = !role.may_remove_last(has_password);
		match store
			.remove(user, passkey, keep_last)
			.await
			.map_err(Error::store)?
		{
			Removal::Removed { remaining } => Ok(Removed {
				passkey: passkey.clone(),
				remaining,
			}),
			Removal::NotFound => Err(Error::NotFound),
			Removal::Last => Err(Error::LastCredential),
		}
	}
}

/// A signature counter at or below the stored one says two copies of the key exist.
pub(crate) fn refused(error: WebauthnError, name: Option<String>) -> Error {
	match error {
		WebauthnError::CredentialPossibleCompromise => Error::Cloned { name },
		other => rejected(name, Refusal::Webauthn(other)),
	}
}

fn rejected(name: Option<String>, reason: Refusal) -> Error {
	Error::Rejected { name, reason }
}

/// A passkey whose attestation verified, with what its ceremony carried.
pub(crate) struct Verified<U> {
	pub(crate) user: U,
	pub(crate) passkey: Passkey,
	pub(crate) discoverable: Option<bool>,
	pub(crate) data: Option<String>,
}

async fn unknown<C: CredentialStore>(store: &C, passkey: &Passkey) -> Result<(), Error> {
	match store.find(passkey.cred_id()).await.map_err(Error::store)? {
		Some(_) => Err(Error::Duplicate),
		None => Ok(()),
	}
}

pub(crate) async fn add<C: CredentialStore>(
	store: &C,
	verified: Verified<C::User>,
	label: &str,
) -> Result<Registered<C::User, C::PasskeyId>, Error> {
	let Verified {
		user,
		passkey,
		discoverable,
		data,
	} = verified;
	unknown(store, &passkey).await?;
	let first = store
		.passkeys(&user)
		.await
		.map_err(Error::store)?
		.is_empty();
	let id = store
		.add(&user, &passkey, label)
		.await
		.map_err(Error::store)?;
	Ok(Registered {
		user,
		passkey: id,
		first,
		discoverable,
		data,
	})
}

pub(crate) async fn enrolment<C: CredentialStore>(
	store: &C,
	verified: Verified<C::User>,
	grant: String,
) -> Result<Enrolment<C::User>, Error> {
	unknown(store, &verified.passkey).await?;
	Ok(Enrolment {
		user: verified.user,
		grant,
		passkey: verified.passkey,
		discoverable: verified.discoverable,
		data: verified.data,
	})
}

fn discoverable(credential: &RegisterPublicKeyCredential) -> Option<bool> {
	credential
		.extensions
		.cred_props
		.as_ref()
		.and_then(|props| props.rk)
}

pub(crate) async fn write_back<C: CredentialStore>(
	store: &C,
	mut stored: StoredPasskey<C::User, C::PasskeyId>,
	result: &AuthenticationResult,
) -> Result<SignedIn<C::User, C::PasskeyId>, Error> {
	let updated = stored
		.passkey
		.update_credential(result)
		.ok_or_else(|| rejected(None, Refusal::UnknownCredential))?;
	if updated {
		store
			.update(&stored.id, &stored.passkey)
			.await
			.map_err(Error::store)?;
	}
	Ok(SignedIn {
		user: stored.user,
		passkey: stored.id,
		at: SystemTime::now(),
		updated,
	})
}
