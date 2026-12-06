use std::time::UNIX_EPOCH;

use serde::{Deserialize, Serialize};
use webauthn_rs::prelude::{
	CreationChallengeResponse, PublicKeyCredential, RegisterPublicKeyCredential,
	RequestChallengeResponse,
};

use crate::StepUp;

/// What a registration start answers: the ceremony id and the options for
/// `navigator.credentials.create`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
pub struct RegistrationChallenge {
	pub ceremony: String,
	#[cfg_attr(test, ts(type = "import(\"../json\").CreationOptionsJSON"))]
	pub options: CreationChallengeResponse,
}

/// What a sign-in start answers: the ceremony id and the options for
/// `navigator.credentials.get`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
pub struct SignInChallenge {
	pub ceremony: String,
	#[cfg_attr(test, ts(type = "import(\"../json\").RequestOptionsJSON"))]
	pub options: RequestChallengeResponse,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
pub struct RegistrationFinish {
	pub ceremony: String,
	#[cfg_attr(test, ts(type = "import(\"../json\").RegistrationResponseJSON"))]
	pub credential: RegisterPublicKeyCredential,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
pub struct SignInFinish {
	pub ceremony: String,
	#[cfg_attr(test, ts(type = "import(\"../json\").AuthenticationResponseJSON"))]
	pub credential: PublicKeyCredential,
}

pub const STEP_UP_CODE: &str = "step_up_required";

/// The body of a refused action that needs a fresh sign-in, read by `readStepUp` in the browser.
/// `signed_in_at` is the last human sign-in in Unix seconds, `window` in seconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
pub struct StepUpRequired {
	#[cfg_attr(test, ts(type = "\"step_up_required\""))]
	pub code: String,
	#[cfg_attr(test, ts(type = "number | null"))]
	pub signed_in_at: Option<u64>,
	#[cfg_attr(test, ts(type = "number"))]
	pub window: u64,
}

impl From<StepUp> for StepUpRequired {
	fn from(step_up: StepUp) -> Self {
		Self {
			code: STEP_UP_CODE.into(),
			signed_in_at: step_up
				.signed_in_at
				.and_then(|at| at.duration_since(UNIX_EPOCH).ok())
				.map(|d| d.as_secs()),
			window: step_up.window.as_secs(),
		}
	}
}
