use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use axum::extract::rejection::JsonRejection;
use axum::extract::{DefaultBodyLimit, Request, State as Extract};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::{Json, Router};
use kagi::{Error, RegistrationFinish, SignInFinish, StepUp, StepUpRequired, StoreError};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::state::{SESSION_SECONDS, hash, now};
use crate::{Owner, Store};

const MAX_BODY: usize = 64 * 1024;
const MAX_FAILURES: u32 = 20;
const FAILURE_WINDOW: Duration = Duration::from_secs(15 * 60);
const MAX_ADDRESSES: usize = 1024;

/// Why a request was turned down, in the words the browser may hear.
#[derive(Debug)]
pub(crate) enum Failure {
	Invalid,
	Refused,
	StepUp(StepUp),
	NotFound,
	Taken,
	Added,
	Full,
	TooMany(Duration),
	Internal(String),
}

impl From<StoreError> for Failure {
	fn from(error: StoreError) -> Self {
		Self::Internal(error.to_string())
	}
}

impl From<StepUp> for Failure {
	fn from(step_up: StepUp) -> Self {
		Self::StepUp(step_up)
	}
}

impl From<Error> for Failure {
	fn from(error: Error) -> Self {
		match error {
			Error::Rejected { reason, .. } => {
				tracing::warn!(%reason, "passkey refused");
				Self::Refused
			}
			Error::Cloned { .. } => {
				tracing::warn!("passkey refused: its counter went backwards, it may be a copy");
				Self::Refused
			}
			Error::Ceremony | Error::Purpose | Error::Binding => {
				tracing::warn!(%error, "passkey refused");
				Self::Refused
			}
			Error::StepUp(step_up) => Self::StepUp(step_up),
			Error::Duplicate => Self::Added,
			Error::TooMany { retry_after } => Self::TooMany(retry_after),
			Error::Busy => Self::TooMany(Duration::from_secs(60)),
			Error::NotFound => Self::NotFound,
			other => Self::Internal(other.to_string()),
		}
	}
}

impl From<JsonRejection> for Failure {
	fn from(_: JsonRejection) -> Self {
		Self::Invalid
	}
}

impl IntoResponse for Failure {
	fn into_response(self) -> Response {
		let (status, code) = match self {
			Self::StepUp(step_up) => {
				return (StatusCode::FORBIDDEN, Json(StepUpRequired::from(step_up)))
					.into_response();
			}
			Self::TooMany(wait) => {
				let wait = [(header::RETRY_AFTER, wait.as_secs().max(1).to_string())];
				let body = Json(json!({ "error": "too_many" }));
				return (StatusCode::TOO_MANY_REQUESTS, wait, body).into_response();
			}
			Self::Internal(error) => {
				tracing::error!(%error, "passkeys failed");
				(StatusCode::INTERNAL_SERVER_ERROR, "failed")
			}
			Self::Invalid => (StatusCode::BAD_REQUEST, "invalid"),
			Self::Refused => (StatusCode::UNAUTHORIZED, "refused"),
			Self::NotFound => (StatusCode::NOT_FOUND, "not_found"),
			Self::Taken => (StatusCode::CONFLICT, "name_taken"),
			Self::Added => (StatusCode::CONFLICT, "already_added"),
			Self::Full => (StatusCode::CONFLICT, "full"),
		};
		(status, Json(json!({ "error": code }))).into_response()
	}
}

/// Refused attempts per address. The tokens cannot be guessed; this keeps the log readable.
#[derive(Default)]
struct Failures(Mutex<HashMap<Option<IpAddr>, (Instant, u32)>>);

impl Failures {
	fn check(&self, address: Option<IpAddr>, now: Instant) -> Result<(), Failure> {
		let failures = self.0.lock().unwrap_or_else(PoisonError::into_inner);
		match failures.get(&address.map(kagi::network)) {
			Some((since, count)) if *count >= MAX_FAILURES && now - *since < FAILURE_WINDOW => {
				Err(Failure::TooMany(FAILURE_WINDOW - (now - *since)))
			}
			_ => Ok(()),
		}
	}

	fn count(&self, address: Option<IpAddr>, now: Instant) {
		let mut failures = self.0.lock().unwrap_or_else(PoisonError::into_inner);
		if failures.len() >= MAX_ADDRESSES {
			failures.retain(|_, (since, _)| now - *since < FAILURE_WINDOW);
		}
		let entry = failures
			.entry(address.map(kagi::network))
			.or_insert((now, 0));
		if now - entry.0 >= FAILURE_WINDOW {
			*entry = (now, 0);
		}
		entry.1 += 1;
	}
}

struct App<S> {
	owner: Owner<S>,
	failures: Failures,
}

type Shared<S> = Extract<Arc<App<S>>>;
type Body<T> = Result<Json<T>, JsonRejection>;

impl<S: Store> App<S> {
	fn cookie<'a>(&self, headers: &'a HeaderMap) -> Option<&'a str> {
		let name = self.cookie_name();
		headers
			.get_all(header::COOKIE)
			.iter()
			.filter_map(|value| value.to_str().ok())
			.flat_map(|value| value.split(';'))
			.find_map(|pair| pair.trim().strip_prefix(name.as_str())?.strip_prefix('='))
	}

	fn cookie_name(&self) -> String {
		format!("__Host-{}_session", self.owner.app)
	}

	fn set_cookie(&self, token: &str, seconds: u64) -> [(header::HeaderName, String); 1] {
		let name = self.cookie_name();
		let value =
			format!("{name}={token}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age={seconds}");
		[(header::SET_COOKIE, value)]
	}

	/// Runs an attempt that proves who somebody is, and counts it when it is refused.
	async fn attempt<T>(
		&self,
		address: Option<IpAddr>,
		attempt: impl Future<Output = Result<T, Failure>>,
	) -> Result<T, Failure> {
		self.failures.check(address, Instant::now())?;
		let result = attempt.await;
		if matches!(result, Err(Failure::Refused)) {
			self.failures.count(address, Instant::now());
		}
		result
	}
}

/// The last `x-forwarded-for` entry is the one the proxy in front added; earlier ones are the
/// client's own claim.
fn address(headers: &HeaderMap) -> Option<IpAddr> {
	let value = headers
		.get_all("x-forwarded-for")
		.iter()
		.next_back()?
		.to_str()
		.ok()?;
	value.rsplit(',').next()?.trim().parse().ok()
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
struct OwnerStatus {
	/// Somebody can sign in: there is at least one passkey.
	ready: bool,
	signed_in: bool,
	/// Empty without a session.
	passkeys: Vec<OwnerPasskey>,
	/// The apps that signed in through the browser; absent where none can.
	#[serde(skip_serializing_if = "Option::is_none")]
	#[cfg_attr(test, ts(optional))]
	apps: Option<Vec<OwnerApp>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
struct OwnerApp {
	#[cfg_attr(test, ts(type = "number"))]
	id: u64,
	/// What the device called itself.
	name: String,
	#[cfg_attr(test, ts(type = "number"))]
	signed_in_at: u64,
	/// To the day.
	#[cfg_attr(test, ts(type = "number"))]
	last_used_at: u64,
}

/// Times are Unix seconds.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(test, derive(ts_rs::TS), ts(export))]
struct OwnerPasskey {
	#[cfg_attr(test, ts(type = "number"))]
	id: u64,
	name: String,
	#[cfg_attr(test, ts(type = "number"))]
	created_at: u64,
	#[cfg_attr(test, ts(type = "number | null"))]
	last_used_at: Option<u64>,
	/// It opened this session.
	current: bool,
}

#[derive(Deserialize)]
struct Named {
	name: String,
}

#[derive(Deserialize)]
struct Chosen {
	id: u64,
}

#[derive(Deserialize)]
struct Token {
	token: String,
}

#[derive(Deserialize)]
struct LinkStart {
	token: String,
	name: String,
}

#[derive(Deserialize)]
struct LinkFinish {
	token: String,
	#[serde(flatten)]
	finish: RegistrationFinish,
}

async fn status<S: Store>(
	Extract(app): Shared<S>,
	headers: HeaderMap,
) -> Result<Response, Failure> {
	let cookie = app.cookie(&headers);
	let (state, hash, extended) = app.owner.current(cookie).await?;
	let session = hash.and_then(|hash| state.sessions.iter().find(|s| s.token_sha256 == hash));
	let current = session.map(|session| session.passkey);
	let passkeys = state.passkeys.iter().filter(|_| current.is_some());
	let now = now();
	let apps = app.owner.phones.as_ref().map(|_| {
		let held = state.devices.iter();
		held.filter(|d| current.is_some() && d.expires_at > now)
			.map(|d| OwnerApp {
				id: d.id,
				name: d.name.clone(),
				signed_in_at: d.signed_in_at,
				last_used_at: d.last_used_at,
			})
			.collect()
	});
	let body = Json(OwnerStatus {
		apps,
		ready: !state.passkeys.is_empty(),
		signed_in: current.is_some(),
		passkeys: passkeys
			.map(|held| OwnerPasskey {
				id: held.id,
				name: held.name.clone(),
				created_at: held.created_at,
				last_used_at: held.last_used_at,
				current: current == Some(held.id),
			})
			.collect(),
	});
	Ok(match cookie.filter(|_| extended) {
		Some(token) => (app.set_cookie(token, SESSION_SECONDS), body).into_response(),
		None => body.into_response(),
	})
}

async fn login_start<S: Store>(
	Extract(app): Shared<S>,
	headers: HeaderMap,
) -> Result<Response, Failure> {
	Ok(Json(app.owner.start_sign_in(address(&headers)).await?).into_response())
}

async fn login_finish<S: Store>(
	Extract(app): Shared<S>,
	headers: HeaderMap,
	body: Body<SignInFinish>,
) -> Result<Response, Failure> {
	let Json(finish) = body?;
	let sign_in =
		app.owner
			.finish_sign_in(&finish.ceremony, &finish.credential, app.cookie(&headers));
	let token = app.attempt(address(&headers), sign_in).await?;
	Ok((
		StatusCode::NO_CONTENT,
		app.set_cookie(&token, SESSION_SECONDS),
	)
		.into_response())
}

async fn logout<S: Store>(
	Extract(app): Shared<S>,
	headers: HeaderMap,
) -> Result<Response, Failure> {
	if let Some(cookie) = app.cookie(&headers) {
		app.owner.sign_out(cookie).await?;
	}
	Ok((StatusCode::NO_CONTENT, app.set_cookie("", 0)).into_response())
}

async fn logout_everywhere<S: Store>(
	Extract(app): Shared<S>,
	headers: HeaderMap,
) -> Result<Response, Failure> {
	app.owner.sign_out_everywhere(app.cookie(&headers)).await?;
	Ok((StatusCode::NO_CONTENT, app.set_cookie("", 0)).into_response())
}

async fn link<S: Store>(
	Extract(app): Shared<S>,
	headers: HeaderMap,
	body: Body<Token>,
) -> Result<StatusCode, Failure> {
	app.attempt(address(&headers), app.owner.check_link(&body?.token))
		.await?;
	Ok(StatusCode::NO_CONTENT)
}

async fn link_start<S: Store>(
	Extract(app): Shared<S>,
	headers: HeaderMap,
	body: Body<LinkStart>,
) -> Result<Response, Failure> {
	let (address, Json(body)) = (address(&headers), body?);
	let grant = app.attempt(address, app.owner.link(&body.token)).await?;
	Ok(Json(app.owner.start_adding(&grant, &body.name, address).await?).into_response())
}

async fn link_finish<S: Store>(
	Extract(app): Shared<S>,
	headers: HeaderMap,
	body: Body<LinkFinish>,
) -> Result<StatusCode, Failure> {
	let Json(LinkFinish { token, finish }) = body?;
	let add = async {
		let grant = app.owner.link(&token).await?;
		app.owner
			.finish_adding(grant, &finish.ceremony, &finish.credential)
			.await
	};
	app.attempt(address(&headers), add).await?;
	Ok(StatusCode::NO_CONTENT)
}

async fn add_start<S: Store>(
	Extract(app): Shared<S>,
	headers: HeaderMap,
	body: Body<Named>,
) -> Result<Response, Failure> {
	let grant = app.owner.session(app.cookie(&headers)).await?;
	let started = app
		.owner
		.start_adding(&grant, &body?.name, address(&headers))
		.await?;
	Ok(Json(started).into_response())
}

async fn add_finish<S: Store>(
	Extract(app): Shared<S>,
	headers: HeaderMap,
	body: Body<RegistrationFinish>,
) -> Result<StatusCode, Failure> {
	let grant = app.owner.session(app.cookie(&headers)).await?;
	let Json(finish) = body?;
	app.owner
		.finish_adding(grant, &finish.ceremony, &finish.credential)
		.await?;
	Ok(StatusCode::NO_CONTENT)
}

async fn remove<S: Store>(
	Extract(app): Shared<S>,
	headers: HeaderMap,
	body: Body<Chosen>,
) -> Result<StatusCode, Failure> {
	app.owner.remove(app.cookie(&headers), body?.id).await?;
	Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
struct AppStart {
	challenge: String,
	name: String,
}

#[derive(Deserialize)]
struct AppFinish {
	code: String,
	verifier: String,
}

fn bearer(headers: &HeaderMap) -> Option<&str> {
	let value = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
	value.strip_prefix("Bearer ")
}

async fn app_start<S: Store>(
	Extract(app): Shared<S>,
	headers: HeaderMap,
	body: Body<AppStart>,
) -> Result<Response, Failure> {
	let Json(AppStart { challenge, name }) = body?;
	let cookie = app.cookie(&headers);
	let address = app.owner.start_app(cookie, &challenge, &name).await?;
	Ok(Json(json!({ "address": address })).into_response())
}

async fn app_finish<S: Store>(
	Extract(app): Shared<S>,
	headers: HeaderMap,
	body: Body<AppFinish>,
) -> Result<Response, Failure> {
	let Json(AppFinish { code, verifier }) = body?;
	let finish = app.owner.finish_app(&code, &verifier);
	let token = app.attempt(address(&headers), finish).await?;
	Ok(Json(json!({ "token": token })).into_response())
}

/// For the proxy in front of the app's files, such as nginx's `auth_request`.
async fn app_check<S: Store>(
	Extract(app): Shared<S>,
	headers: HeaderMap,
) -> Result<StatusCode, Failure> {
	let login = bearer(&headers).ok_or(Failure::Refused)?;
	if app.owner.app_holds(login).await? {
		Ok(StatusCode::NO_CONTENT)
	} else {
		Err(Failure::Refused)
	}
}

async fn app_end<S: Store>(
	Extract(app): Shared<S>,
	headers: HeaderMap,
) -> Result<StatusCode, Failure> {
	app.owner
		.end_app(bearer(&headers).ok_or(Failure::Refused)?)
		.await?;
	Ok(StatusCode::NO_CONTENT)
}

async fn app_remove<S: Store>(
	Extract(app): Shared<S>,
	headers: HeaderMap,
	body: Body<Chosen>,
) -> Result<StatusCode, Failure> {
	app.owner.remove_app(app.cookie(&headers), body?.id).await?;
	Ok(StatusCode::NO_CONTENT)
}

fn from_page_of(origin: &str, headers: &HeaderMap) -> bool {
	let header = |name| headers.get(name).map(HeaderValue::as_bytes);
	header("origin") == Some(origin.as_bytes())
		&& header("sec-fetch-site").is_none_or(|site| site == b"same-origin")
}

/// Called by the app itself. They take a code or a login from the request, never the cookie, so
/// another site's page gains nothing by calling them.
const APP_ONLY: [&str; 2] = ["/app/finish", "/app/end"];

/// A browser names the page every POST comes from. `SameSite` alone lets sibling subdomains in.
async fn same_origin<S: Store>(Extract(app): Shared<S>, request: Request, next: Next) -> Response {
	let foreign = request.method() != Method::GET
		&& !APP_ONLY.contains(&request.uri().path())
		&& !from_page_of(&app.owner.origin, request.headers());
	let mut response = if foreign {
		(StatusCode::FORBIDDEN, Json(json!({ "error": "origin" }))).into_response()
	} else {
		next.run(request).await
	};
	response
		.headers_mut()
		.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
	response
}

impl<S: Store> Owner<S> {
	/// The routes under `/auth/passkey`, to merge into the app's router. The app's own rules on
	/// who may reach it go around them.
	pub fn router<T: Clone + Send + Sync + 'static>(self) -> Router<T> {
		self.router_and_gate().0
	}

	/// The same routes, and the check for the app's own.
	pub fn router_and_gate<T: Clone + Send + Sync + 'static>(self) -> (Router<T>, Gate<S>) {
		let app = Arc::new(App {
			owner: self,
			failures: Failures::default(),
		});
		let gate = Gate(Arc::clone(&app));
		let routes = Router::new()
			.route("/", get(status::<S>))
			.route("/login/start", post(login_start::<S>))
			.route("/login/finish", post(login_finish::<S>))
			.route("/logout", post(logout::<S>))
			.route("/logout/everywhere", post(logout_everywhere::<S>))
			.route("/link", post(link::<S>))
			.route("/link/start", post(link_start::<S>))
			.route("/link/finish", post(link_finish::<S>))
			.route("/add/start", post(add_start::<S>))
			.route("/add/finish", post(add_finish::<S>))
			.route("/remove", post(remove::<S>))
			.route("/app/start", post(app_start::<S>))
			.route("/app/finish", post(app_finish::<S>))
			.route("/app/check", get(app_check::<S>))
			.route("/app/end", post(app_end::<S>))
			.route("/app/remove", post(app_remove::<S>))
			.fallback(not_found)
			.layer(DefaultBodyLimit::max(MAX_BODY))
			.layer(middleware::from_fn_with_state(
				Arc::clone(&app),
				same_origin::<S>,
			))
			.with_state(app);
		(Router::new().nest("/auth/passkey", routes), gate)
	}
}

/// Why a [`Gate`] stays closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Closed {
	/// Nobody is signed in.
	SignedOut,
	/// There is a session, but the app's own page did not send this change.
	ForeignPage,
	/// The store gave no answer; the reason is in the log.
	Unknown,
}

/// Decides for the app's own routes whether the person's session came with a request.
pub struct Gate<S>(Arc<App<S>>);

impl<S> Clone for Gate<S> {
	fn clone(&self) -> Self {
		Self(Arc::clone(&self.0))
	}
}

impl<S: Store> Gate<S> {
	/// A session alone reads. Everything but GET and HEAD also needs the `Origin` of the app's
	/// own page. It extends no session: the page's `status()` does.
	///
	/// # Errors
	/// Says why the request must be turned down.
	pub async fn check(&self, method: &Method, headers: &HeaderMap) -> Result<(), Closed> {
		let cookie = self.0.cookie(headers).ok_or(Closed::SignedOut)?;
		let state = self.0.owner.store.read().await.map_err(|error| {
			tracing::error!(%error, "passkeys failed");
			Closed::Unknown
		})?;
		if state.session(&hash(cookie), now()).is_none() {
			return Err(Closed::SignedOut);
		}
		let reads = matches!(*method, Method::GET | Method::HEAD);
		if reads || from_page_of(&self.0.owner.origin, headers) {
			Ok(())
		} else {
			Err(Closed::ForeignPage)
		}
	}
}

async fn not_found() -> Failure {
	Failure::NotFound
}

/// The same routes while passkeys are off: all answer 404, so an app that serves its page for
/// any unknown address does not serve it here.
pub fn off<T: Clone + Send + Sync + 'static>() -> Router<T> {
	Router::new()
		.route("/auth/passkey", any(not_found))
		.route("/auth/passkey/{*rest}", any(not_found))
}
