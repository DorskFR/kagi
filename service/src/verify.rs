//! The ceremonies alone, for an app with accounts of its own in another language. The app keeps
//! the passkeys and decides who may do what; nothing is stored here but open ceremonies.

use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};

use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use kagi_owner::kagi::{
	Account, CredentialStore, Error, Kagi, MemoryCeremonies, Passkey, Proof, PublicKeyCredential,
	RegisterPublicKeyCredential, RegistrationChallenge, Removal, ResidentKey, Settings,
	SignInChallenge, StoreError, StoredPasskey, Url, Uuid, derived_handle,
};
use serde::{Deserialize, Serialize};
use serde_json::json;

const MAX_BODY: usize = 256 * 1024;

struct Verifier {
	app: String,
	kagi: Kagi<String>,
}

type Shared = State<Arc<Verifier>>;
type Body<T> = Result<Json<T>, JsonRejection>;

/// The passkeys one request brought along: of one user, or the one a sign-in names.
struct Brought<'a> {
	app: &'a str,
	held: Vec<(String, Passkey)>,
	updated: Mutex<Option<Passkey>>,
}

impl<'a> Brought<'a> {
	fn new(app: &'a str, held: Vec<(String, Passkey)>) -> Self {
		Self {
			app,
			held,
			updated: Mutex::default(),
		}
	}

	fn stored(&self, wanted: impl Fn(&str, &Passkey) -> bool) -> Vec<StoredPasskey<String, ()>> {
		let held = self.held.iter();
		held.filter(|(user, passkey)| wanted(user, passkey))
			.map(|(user, passkey)| StoredPasskey {
				id: (),
				user: user.clone(),
				passkey: passkey.clone(),
			})
			.collect()
	}
}

impl CredentialStore for Brought<'_> {
	type User = String;
	type PasskeyId = ();
	type Error = StoreError;

	fn user_handle(&self, user: &String) -> Uuid {
		derived_handle(&format!("kagi-verify:{}", self.app), user.as_bytes())
	}

	async fn passkeys(&self, user: &String) -> Result<Vec<StoredPasskey<String, ()>>, StoreError> {
		Ok(self.stored(|of, _| of == user))
	}

	async fn find(&self, id: &[u8]) -> Result<Option<StoredPasskey<String, ()>>, StoreError> {
		Ok(self.stored(|_, held| held.cred_id().as_slice() == id).pop())
	}

	async fn add(&self, _: &String, _: &Passkey, _: &str) -> Result<(), StoreError> {
		Err("the app keeps the passkeys".into())
	}

	async fn update(&self, (): &(), passkey: &Passkey) -> Result<(), StoreError> {
		*self.updated.lock().unwrap_or_else(PoisonError::into_inner) = Some(passkey.clone());
		Ok(())
	}

	async fn remove(&self, _: &String, (): &(), _: bool) -> Result<Removal, StoreError> {
		Err("the app keeps the passkeys".into())
	}
}

struct Failure(Error);

impl From<Error> for Failure {
	fn from(error: Error) -> Self {
		Self(error)
	}
}

impl IntoResponse for Failure {
	fn into_response(self) -> Response {
		let (status, code) = match self.0 {
			Error::Rejected { reason, .. } => {
				tracing::warn!(%reason, "passkey refused");
				(StatusCode::UNAUTHORIZED, "refused")
			}
			error @ (Error::Cloned { .. } | Error::Ceremony | Error::Purpose | Error::Binding) => {
				tracing::warn!(%error, "passkey refused");
				(StatusCode::UNAUTHORIZED, "refused")
			}
			Error::Duplicate => (StatusCode::CONFLICT, "already_added"),
			Error::TooMany { retry_after } => {
				let wait = [(
					header::RETRY_AFTER,
					retry_after.as_secs().max(1).to_string(),
				)];
				let body = Json(json!({ "error": "too_many" }));
				return (StatusCode::TOO_MANY_REQUESTS, wait, body).into_response();
			}
			Error::Busy => (StatusCode::TOO_MANY_REQUESTS, "too_many"),
			error => {
				tracing::error!(%error, "passkeys failed");
				(StatusCode::INTERNAL_SERVER_ERROR, "failed")
			}
		};
		(status, Json(json!({ "error": code }))).into_response()
	}
}

fn unreadable(error: &JsonRejection) -> Response {
	tracing::warn!(%error, "not a request of the app");
	(StatusCode::BAD_REQUEST, Json(json!({ "error": "invalid" }))).into_response()
}

fn answer<T: Serialize>(result: Result<T, Error>) -> Response {
	result
		.map(Json)
		.map_err(Failure)
		.map_or_else(IntoResponse::into_response, IntoResponse::into_response)
}

/// `binding` names what must finish the ceremony, such as the session; `data` comes back at the
/// finish, such as the passkey's name.
#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct AddStart {
	user: String,
	name: String,
	display_name: String,
	binding: String,
	data: String,
	address: Option<IpAddr>,
	/// All the user has, so that no device gets a second one.
	passkeys: Vec<Passkey>,
}

#[derive(Deserialize)]
struct AddFinish {
	ceremony: String,
	binding: String,
	credential: RegisterPublicKeyCredential,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct Added {
	/// Who started it. The app checks that it is still them.
	user: String,
	data: String,
	/// Unique in the app's table: what a sign-in's `credential.id` says.
	credential_id: String,
	passkey: Passkey,
}

#[derive(Deserialize)]
struct SignInStart {
	address: Option<IpAddr>,
}

#[derive(Deserialize)]
struct SignInFinish {
	ceremony: String,
	credential: PublicKeyCredential,
	/// What the app holds under `credential.id`, if anything.
	held: Option<Held>,
}

#[derive(Deserialize)]
struct Held {
	user: String,
	passkey: Passkey,
}

#[derive(Serialize)]
struct SignedIn {
	user: String,
	/// To store in place of the old one when it is there.
	passkey: Option<Passkey>,
}

impl Verifier {
	async fn start_adding(&self, asked: AddStart) -> Result<RegistrationChallenge, Error> {
		let of = |passkey| (asked.user.clone(), passkey);
		let store = Brought::new(&self.app, asked.passkeys.into_iter().map(of).collect());
		let account = Account {
			user: asked.user.clone(),
			name: &asked.name,
			display_name: &asked.display_name,
		};
		// The app has checked the person, by their password or a recent sign-in.
		let proof = Proof::Grant {
			grant: String::new(),
		};
		self.kagi
			.start_registration_with(
				&store,
				account,
				proof,
				&asked.binding,
				asked.address,
				&asked.data,
			)
			.await
	}

	async fn finish_adding(&self, asked: AddFinish) -> Result<Added, Error> {
		let store = Brought::new(&self.app, Vec::new());
		let added = self
			.kagi
			.finish_enrolment(&store, &asked.ceremony, &asked.binding, &asked.credential)
			.await?;
		Ok(Added {
			user: added.user,
			data: added.data.unwrap_or_default(),
			credential_id: URL_SAFE_NO_PAD.encode(added.passkey.cred_id()),
			passkey: added.passkey,
		})
	}

	async fn finish_sign_in(&self, asked: SignInFinish) -> Result<SignedIn, Error> {
		let held = asked.held.into_iter().map(|held| (held.user, held.passkey));
		let store = Brought::new(&self.app, held.collect());
		let signed_in = self
			.kagi
			.finish_sign_in(&store, &asked.ceremony, &asked.credential)
			.await?;
		Ok(SignedIn {
			user: signed_in.user,
			passkey: store
				.updated
				.into_inner()
				.unwrap_or_else(PoisonError::into_inner),
		})
	}
}

async fn add_start(State(app): Shared, body: Body<AddStart>) -> Response {
	match body {
		Ok(Json(asked)) => answer(app.start_adding(asked).await),
		Err(error) => unreadable(&error),
	}
}

async fn add_finish(State(app): Shared, body: Body<AddFinish>) -> Response {
	match body {
		Ok(Json(asked)) => answer(app.finish_adding(asked).await),
		Err(error) => unreadable(&error),
	}
}

async fn sign_in_start(State(app): Shared, body: Body<SignInStart>) -> Response {
	let started = match body {
		Ok(Json(asked)) => app.kagi.start_discoverable(asked.address, false).await,
		Err(error) => return unreadable(&error),
	};
	answer::<SignInChallenge>(started)
}

async fn sign_in_finish(State(app): Shared, body: Body<SignInFinish>) -> Response {
	match body {
		Ok(Json(asked)) => answer(app.finish_sign_in(asked).await),
		Err(error) => unreadable(&error),
	}
}

/// Routes for the app alone: whoever reaches them is taken for the app. `app` is part of every
/// passkey's user handle, so with another name none of them signs in any more.
pub fn router(app: &str, url: &Url) -> Result<Router, Error> {
	let plain = |c: char| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-';
	if app.is_empty() || !app.chars().all(plain) {
		return Err(Error::Config(format!("{app:?} is no app name")));
	}
	let mut key = [0u8; 32];
	getrandom::fill(&mut key).map_err(|error| Error::Internal(error.to_string()))?;
	// A sign-in names nobody, so no decoy is ever made: the key need not outlive the process
	let settings = Settings {
		resident_key: ResidentKey::Required,
		..Settings::new(url, app, &key)
	};
	let verifier = Verifier {
		app: app.to_owned(),
		kagi: Kagi::new(settings, MemoryCeremonies::default())?,
	};
	Ok(Router::new()
		.route("/verify/add/start", post(add_start))
		.route("/verify/add/finish", post(add_finish))
		.route("/verify/sign-in/start", post(sign_in_start))
		.route("/verify/sign-in/finish", post(sign_in_finish))
		.layer(DefaultBodyLimit::max(MAX_BODY))
		.with_state(Arc::new(verifier)))
}

#[cfg(test)]
#[path = "../../owner/src/tests/soft.rs"]
mod soft;

#[cfg(test)]
mod tests {
	use axum::body::Body as Bytes;
	use axum::http::Request;
	use http_body_util::BodyExt;
	use serde_json::Value;
	use tower::ServiceExt;

	use super::soft::SoftKey;
	use super::*;

	const ORIGIN: &str = "https://app.example";

	fn app(name: &str) -> Router {
		router(name, &Url::parse(ORIGIN).unwrap()).unwrap()
	}

	async fn post(app: &Router, path: &str, body: Value) -> (StatusCode, Value) {
		let request = Request::post(format!("/verify{path}"))
			.header("content-type", "application/json")
			.body(Bytes::from(body.to_string()))
			.unwrap();
		let answer = app.clone().oneshot(request).await.unwrap();
		let status = answer.status();
		let bytes = answer.into_body().collect().await.unwrap().to_bytes();
		(status, serde_json::from_slice(&bytes).unwrap())
	}

	fn start(user: &str, passkeys: &[&Value]) -> Value {
		json!({
			"user": user, "name": format!("{user}@app.example"), "displayName": user,
			"binding": format!("session of {user}"), "data": "Phone", "passkeys": passkeys,
		})
	}

	async fn add(app: &Router, user: &str, key: &mut SoftKey) -> Value {
		let (status, started) = post(app, "/add/start", start(user, &[])).await;
		assert_eq!(status, StatusCode::OK, "{started}");
		let finish = json!({
			"ceremony": started["ceremony"], "binding": format!("session of {user}"),
			"credential": key.register(&started["options"]),
		});
		let (status, added) = post(app, "/add/finish", finish).await;
		assert_eq!(status, StatusCode::OK, "{added}");
		added
	}

	async fn sign_in(app: &Router, key: &SoftKey, held: Value) -> (StatusCode, Value) {
		let (_, started) = post(app, "/sign-in/start", json!({})).await;
		let credential = key.sign(&started["options"]);
		let finish = json!({
			"ceremony": started["ceremony"], "credential": credential, "held": held,
		});
		post(app, "/sign-in/finish", finish).await
	}

	fn refused((status, body): (StatusCode, Value)) {
		assert_eq!(
			(status, body),
			(StatusCode::UNAUTHORIZED, json!({ "error": "refused" }))
		);
	}

	#[tokio::test]
	async fn a_passkey_signs_in_the_user_it_was_made_for() {
		let (app, mut key) = (app("app"), SoftKey::new(1, ORIGIN));
		let added = add(&app, "7", &mut key).await;
		assert_eq!(
			(&added["user"], &added["data"]),
			(&json!("7"), &json!("Phone"))
		);
		let credential = key.sign(&post(&app, "/sign-in/start", json!({})).await.1["options"]);
		assert_eq!(added["credentialId"], credential["id"]);

		let held = json!({ "user": "7", "passkey": added["passkey"] });
		let (status, body) = sign_in(&app, &key, held).await;
		assert_eq!((status, &body["user"]), (StatusCode::OK, &json!("7")));
	}

	#[tokio::test]
	async fn a_passkey_never_signs_in_another_user() {
		let app = app("app");
		let (mut a, mut b) = (SoftKey::new(1, ORIGIN), SoftKey::new(2, ORIGIN));
		let (of_a, of_b) = (add(&app, "7", &mut a).await, add(&app, "8", &mut b).await);
		// The app's table says the wrong user, holds another passkey, or nothing.
		refused(sign_in(&app, &a, json!({ "user": "8", "passkey": of_a["passkey"] })).await);
		refused(sign_in(&app, &a, json!({ "user": "8", "passkey": of_b["passkey"] })).await);
		refused(sign_in(&app, &a, Value::Null).await);
	}

	#[tokio::test]
	async fn a_passkey_of_another_app_or_site_is_refused() {
		let (app, other) = (app("app"), app("other"));
		let mut key = SoftKey::new(1, ORIGIN);
		let added = add(&other, "7", &mut key).await;
		refused(
			sign_in(
				&app,
				&key,
				json!({ "user": "7", "passkey": added["passkey"] }),
			)
			.await,
		);

		let mut foreign = SoftKey::new(2, "https://evil.example");
		let (_, started) = post(&app, "/add/start", start("7", &[])).await;
		let finish = json!({
			"ceremony": started["ceremony"], "binding": "session of 7",
			"credential": foreign.register(&started["options"]),
		});
		refused(post(&app, "/add/finish", finish).await);
	}

	#[tokio::test]
	async fn adding_is_finished_once_and_by_the_session_that_started_it() {
		let (app, mut key) = (app("app"), SoftKey::new(1, ORIGIN));
		for binding in ["session of 8", "session of 7"] {
			let (_, started) = post(&app, "/add/start", start("7", &[])).await;
			let mut finish = json!({
				"ceremony": started["ceremony"], "binding": binding,
				"credential": key.register(&started["options"]),
			});
			let first = post(&app, "/add/finish", finish.clone()).await;
			if binding == "session of 7" {
				assert_eq!(first.0, StatusCode::OK);
			} else {
				refused(first);
			}
			finish["binding"] = json!("session of 7");
			refused(post(&app, "/add/finish", finish).await);
		}
	}

	#[tokio::test]
	async fn a_sign_in_is_good_once() {
		let (app, mut key) = (app("app"), SoftKey::new(1, ORIGIN));
		let added = add(&app, "7", &mut key).await;
		let (_, started) = post(&app, "/sign-in/start", json!({})).await;
		let finish = json!({
			"ceremony": started["ceremony"], "credential": key.sign(&started["options"]),
			"held": { "user": "7", "passkey": added["passkey"] },
		});
		assert_eq!(
			post(&app, "/sign-in/finish", finish.clone()).await.0,
			StatusCode::OK
		);
		refused(post(&app, "/sign-in/finish", finish).await);
	}

	#[tokio::test]
	async fn what_the_user_has_is_named_to_the_device() {
		let (app, mut key) = (app("app"), SoftKey::new(1, ORIGIN));
		let added = add(&app, "7", &mut key).await;
		let (_, started) = post(&app, "/add/start", start("7", &[&added["passkey"]])).await;
		let excluded = &started["options"]["publicKey"]["excludeCredentials"];
		assert_eq!(excluded[0]["id"], added["credentialId"]);
	}

	#[tokio::test]
	async fn one_address_cannot_take_every_ceremony() {
		let app = app("app");
		for _ in 0..20 {
			let from = json!({ "address": "203.0.113.9" });
			assert_eq!(post(&app, "/sign-in/start", from).await.0, StatusCode::OK);
		}
		let from = |address: &str| json!({ "address": address });
		let (status, body) = post(&app, "/sign-in/start", from("203.0.113.9")).await;
		assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{body}");
		let other = post(&app, "/sign-in/start", from("203.0.113.10")).await;
		assert_eq!(other.0, StatusCode::OK);
	}

	#[test]
	fn only_a_plain_name_is_an_app() {
		for name in ["", "Marelle", "my app"] {
			assert!(
				router(name, &Url::parse(ORIGIN).unwrap()).is_err(),
				"{name:?}"
			);
		}
	}

	#[tokio::test]
	async fn nonsense_is_invalid() {
		let (status, body) = post(&app("app"), "/add/start", json!({ "user": 7 })).await;
		assert_eq!(
			(status, body["error"].as_str()),
			(StatusCode::BAD_REQUEST, Some("invalid"))
		);
	}
}
