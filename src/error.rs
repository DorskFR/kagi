use std::time::Duration;

use webauthn_rs::prelude::WebauthnError;

use crate::StepUp;

pub type StoreError = Box<dyn std::error::Error + Send + Sync>;

#[derive(Debug, thiserror::Error)]
pub enum Error {
	#[error("passkeys are misconfigured: {0}")]
	Config(String),
	#[error("too many passkey ceremonies from this address, retry in {}s", retry_after.as_secs())]
	TooMany { retry_after: Duration },
	#[error("too many passkey ceremonies are in flight")]
	Busy,
	#[error("the passkey ceremony is unknown, used or expired")]
	Ceremony,
	#[error("the passkey ceremony was started for something else")]
	Purpose,
	#[error("the passkey ceremony belongs to another session")]
	Binding,
	/// What the app sent to start with is not the SHA-256 of a secret.
	#[error("the app's challenge is not a checksum")]
	Challenge,
	/// The browser's answer did not verify. `name` is the normalised name the sign-in was
	/// started for, so the app can count the failure against it. `reason` is for the server's
	/// log only: sent to a browser it tells which names and passkeys exist.
	#[error("the passkey was not accepted")]
	Rejected {
		name: Option<String>,
		reason: Refusal,
	},
	/// The passkey verified but its signature counter did not move forward: the key may have
	/// been cloned. `name` is as for `Rejected`.
	#[error("the passkey's signature counter went backwards")]
	Cloned { name: Option<String> },
	/// The action needs a sign-in within `StepUp::window`: answer it with `StepUpRequired`.
	#[error("sign in again first")]
	StepUp(StepUp),
	#[error("this passkey is already registered")]
	Duplicate,
	#[error("the last way to sign in cannot be removed")]
	LastCredential,
	#[error("no such passkey")]
	NotFound,
	#[error("credential store: {0}")]
	Store(StoreError),
	#[error("passkeys failed: {0}")]
	Internal(String),
	#[error("webauthn: {0}")]
	Webauthn(#[from] WebauthnError),
}

/// Why an answer was refused. Kept out of `Error`'s message on purpose.
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum Refusal {
	#[error("the answer names no user handle")]
	NoHandle,
	#[error("the store does not hold this passkey")]
	UnknownCredential,
	#[error("the answer names another user than the passkey's owner")]
	OtherUser,
	/// The name has no account or no passkey: the ceremony was a decoy.
	#[error("the name has no passkey to sign in with")]
	NoAccount,
	#[error("webauthn: {0}")]
	Webauthn(WebauthnError),
}

impl From<StepUp> for Error {
	fn from(step_up: StepUp) -> Self {
		Self::StepUp(step_up)
	}
}

impl Error {
	pub(crate) fn store(error: impl Into<StoreError>) -> Self {
		Self::Store(error.into())
	}

	pub(crate) fn internal(error: impl std::fmt::Display) -> Self {
		Self::Internal(error.to_string())
	}
}
