use std::collections::HashMap;
use std::sync::{Mutex, PoisonError};
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

use crate::Error;

const LIFETIME: Duration = Duration::from_secs(60);
const MOST: usize = 16;

struct Open<T> {
	challenge: String,
	held: T,
	since: Instant,
}

/// Codes that hand a sign-in from the browser to an app beside the site (PKCE, RFC 7636, S256 only).
/// Each is good once, right or wrong, and for a minute; `T` is what the app keeps with it. In
/// memory: after a restart the person signs in again.
pub struct AppCodes<T> {
	open: Mutex<HashMap<String, Open<T>>>,
}

impl<T> Default for AppCodes<T> {
	fn default() -> Self {
		Self {
			open: Mutex::default(),
		}
	}
}

fn hash(text: &str) -> String {
	URL_SAFE_NO_PAD.encode(Sha256::digest(text.as_bytes()))
}

impl<T> AppCodes<T> {
	/// A code for the app that made `challenge`: the SHA-256 of its secret, in base64url.
	pub fn start(&self, challenge: &str, held: T) -> Result<String, Error> {
		self.start_at(challenge, held, Instant::now())
	}

	/// What `start` was given, for the app that shows the secret behind the challenge.
	pub fn finish(&self, code: &str, verifier: &str) -> Option<T> {
		self.finish_at(code, verifier, Instant::now())
	}

	pub(crate) fn start_at(&self, challenge: &str, held: T, now: Instant) -> Result<String, Error> {
		if !URL_SAFE_NO_PAD
			.decode(challenge)
			.is_ok_and(|bytes| bytes.len() == 32)
		{
			return Err(Error::Challenge);
		}
		let mut bytes = [0u8; 32];
		getrandom::fill(&mut bytes).map_err(Error::internal)?;
		let code = URL_SAFE_NO_PAD.encode(bytes);
		let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
		open.retain(|_, one| now - one.since < LIFETIME);
		if open.len() >= MOST {
			return Err(Error::TooMany {
				retry_after: LIFETIME,
			});
		}
		open.insert(
			hash(&code),
			Open {
				challenge: challenge.to_owned(),
				held,
				since: now,
			},
		);
		Ok(code)
	}

	pub(crate) fn finish_at(&self, code: &str, verifier: &str, now: Instant) -> Option<T> {
		let mut open = self.open.lock().unwrap_or_else(PoisonError::into_inner);
		open.remove(&hash(code))
			.filter(|one| now - one.since < LIFETIME && one.challenge == hash(verifier))
			.map(|one| one.held)
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	const SECRET: &str = "the app's own secret";

	#[test]
	fn a_code_works_once_for_a_minute_and_for_the_app_that_asked() {
		let codes = AppCodes::default();
		let now = Instant::now();
		let start = |held: u8| codes.start_at(&hash(SECRET), held, now).unwrap();
		let code = start(1);
		assert_eq!(codes.finish_at(&code, SECRET, now), Some(1));
		assert_eq!(codes.finish_at(&code, SECRET, now), None);
		let caught = start(2);
		assert_eq!(codes.finish_at(&caught, "another app's", now), None);
		assert_eq!(codes.finish_at(&caught, SECRET, now), None);
		let (young, old) = (start(3), start(4));
		assert_eq!(
			codes.finish_at(&young, SECRET, now + Duration::from_secs(59)),
			Some(3)
		);
		assert_eq!(codes.finish_at(&old, SECRET, now + LIFETIME), None);
	}

	#[test]
	fn a_challenge_that_is_no_checksum_and_too_many_codes_are_refused() {
		let codes = AppCodes::default();
		let now = Instant::now();
		assert!(matches!(
			codes.start_at(SECRET, 0, now),
			Err(Error::Challenge)
		));
		for _ in 0..MOST {
			codes.start_at(&hash(SECRET), 0, now).unwrap();
		}
		assert!(matches!(
			codes.start_at(&hash(SECRET), 0, now),
			Err(Error::TooMany { .. })
		));
		assert!(codes.start_at(&hash(SECRET), 0, now + LIFETIME).is_ok());
	}
}
