#![doc = include_str!("../docs/reference.md")]

mod android;
mod app;
mod ceremony;
mod credential;
mod decoy;
mod error;
mod kagi;
mod policy;
mod rp;
mod wire;

#[cfg(test)]
mod tests;

pub use android::{AndroidApp, asset_links, parse_android_apps};
pub use app::AppCodes;
pub use ceremony::{
	Ceremony, CeremonyStore, Limits, MemoryCeremonies, Purpose, ceremony_id, ceremony_key, network,
};
pub use credential::{CredentialStore, Removal, Stored, StoredPasskey, derived_handle};
pub use decoy::{Decoys, normalize};
pub use error::{Error, Refusal, StoreError};
pub use kagi::{
	Account, DEFAULT_STEP_UP, Enrolment, Kagi, Registered, Removed, ResidentKey, Settings, SignedIn,
};
pub use policy::{PasskeyRole, Proof, StepUp};
pub use rp::{android_origin, relying_party};
pub use wire::{
	RegistrationChallenge, RegistrationFinish, STEP_UP_CODE, SignInChallenge, SignInFinish,
	StepUpRequired,
};

pub use webauthn_rs;
pub use webauthn_rs::prelude::{
	CreationChallengeResponse, Passkey, PublicKeyCredential, RegisterPublicKeyCredential,
	RequestChallengeResponse, Url, Uuid, Webauthn,
};
