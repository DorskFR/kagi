use std::fmt::Write;

use kagi::{StoreError, Url};

use crate::Store;
use crate::state::{LINK_SECONDS, Link, now, token};

/// What the app offers on its command line. Whoever can run it on the server may add a passkey.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
	/// Makes the link that adds a passkey to the app at this address: good once, for 24 hours. An
	/// earlier one ends.
	Link(Url),
	/// Ends an open link.
	EndLink,
	/// Shows the passkeys.
	List,
	/// Removes a passkey, the sessions it opened and the apps it signed in.
	Remove(u64),
	/// Signs an app out.
	RemoveApp(u64),
}

impl Command {
	/// Runs it and returns the text to print. After [`Command::Link`] that text is a secret.
	pub async fn run(self, store: &impl Store) -> Result<String, StoreError> {
		match self {
			Self::Link(url) => {
				kagi::relying_party(&url, None, "link")?;
				let (token, token_sha256) = token()?;
				let expires_at = now() + LINK_SECONDS;
				let held = store
					.change(move |state| {
						state.link = Some(Link {
							token_sha256,
							expires_at,
						});
						state.passkeys.len()
					})
					.await?;
				let mut page = url.join("/enrol")?;
				page.set_fragment(Some(&token));
				Ok(format!(
					"{page}\n\nGood once, for 24 hours. Passkeys already there: {held}. One you \
					 don't know is somebody else's way in."
				))
			}
			Self::EndLink => {
				let at = now();
				let ended = store
					.change(move |state| state.link.take().is_some_and(|l| l.expires_at > at))
					.await?;
				Ok(if ended {
					"The link no longer works."
				} else {
					"No link was open."
				}
				.into())
			}
			Self::List => {
				let state = store.read().await?;
				let mut text = String::new();
				let ago = |at: u64| format!("{} days ago", now().saturating_sub(at) / 86_400);
				for held in &state.passkeys {
					let used = held.last_used_at.map_or_else(|| "never".into(), ago);
					let added = ago(held.created_at);
					writeln!(
						text,
						"{}  {}  added {added}, used {used}",
						held.id, held.name
					)?;
				}
				for device in state.devices.iter().filter(|d| d.expires_at > now()) {
					let (since, used) = (ago(device.signed_in_at), ago(device.last_used_at));
					writeln!(
						text,
						"app {}  {}  signed in {since}, used {used}",
						device.id, device.name
					)?;
				}
				let open = state.link.is_some_and(|link| link.expires_at > now());
				write!(
					text,
					"{} passkeys, {} link open",
					state.passkeys.len(),
					if open { "one" } else { "no" }
				)?;
				Ok(text)
			}
			Self::Remove(id) => {
				let removed = store.change(move |state| state.remove(id)).await?;
				Ok(if removed {
					"Removed."
				} else {
					"No such passkey."
				}
				.into())
			}
			Self::RemoveApp(id) => {
				let removed = store.change(move |state| state.remove_device(id)).await?;
				Ok(if removed {
					"Signed out."
				} else {
					"No such app."
				}
				.into())
			}
		}
	}
}
