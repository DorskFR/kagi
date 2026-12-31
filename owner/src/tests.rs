mod soft;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Method, Request, StatusCode, header};
use http_body_util::BodyExt;
use kagi::{StoreError, Url};
use serde_json::{Value, json};
use soft::SoftKey;
use tower::ServiceExt;

use crate::state::{Link, SESSION_SECONDS, hash, now};
use crate::{Closed, Command, FileStore, Gate, MemoryStore, Owner, State, Store};

const ORIGIN: &str = "https://app.example";

type Meanwhile = Box<dyn FnOnce(&mut State) + Send>;

/// One store, seen by the app and by the test. `meanwhile` is what another request changes
/// between the app's last look and its next change.
#[derive(Clone, Default)]
struct Both {
	state: Arc<MemoryStore>,
	meanwhile: Arc<Mutex<Option<Meanwhile>>>,
}

impl Store for Both {
	async fn read(&self) -> Result<State, StoreError> {
		self.state.read().await
	}

	async fn change<T, F>(&self, change: F) -> Result<T, StoreError>
	where
		T: Send + 'static,
		F: FnOnce(&mut State) -> T + Send + 'static,
	{
		let meanwhile = self.meanwhile.lock().unwrap().take();
		self.state
			.change(move |state| {
				if let Some(meanwhile) = meanwhile {
					meanwhile(state);
				}
				change(state)
			})
			.await
	}
}

struct Browser {
	app: Router,
	store: Both,
	cookie: Option<String>,
}

fn url() -> Url {
	Url::parse(ORIGIN).unwrap()
}

impl Browser {
	fn new() -> Self {
		let store = Both::default();
		let app = Owner::new("app", &url(), store.clone()).unwrap().router();
		Self {
			app,
			store,
			cookie: None,
		}
	}

	async fn send(&mut self, request: Request<Body>) -> (StatusCode, Value) {
		let answer = self.app.clone().oneshot(request).await.unwrap();
		assert_eq!(
			answer.headers().get("cache-control").map(|v| v.as_bytes()),
			Some(&b"no-store"[..])
		);
		if let Some(set) = answer.headers().get(header::SET_COOKIE) {
			let set = set.to_str().unwrap();
			assert!(set.starts_with("__Host-app_session="), "{set}");
			assert!(
				set.contains("; HttpOnly; Secure; SameSite=Strict; Path=/;"),
				"{set}"
			);
			let pair = set.split(';').next().unwrap().to_owned();
			self.cookie = (!pair.ends_with('=')).then_some(pair);
		}
		let status = answer.status();
		let bytes = answer.into_body().collect().await.unwrap().to_bytes();
		(
			status,
			serde_json::from_slice(&bytes).unwrap_or(Value::Null),
		)
	}

	fn request(&self, method: &str, path: &str) -> axum::http::request::Builder {
		let request = Request::builder()
			.method(method)
			.uri(format!("/auth/passkey{path}"));
		match &self.cookie {
			Some(cookie) => request.header("cookie", format!("other=1; {cookie}")),
			None => request,
		}
	}

	async fn post(&mut self, path: &str, body: Value) -> (StatusCode, Value) {
		let request = self
			.request("POST", path)
			.header("origin", ORIGIN)
			.header("content-type", "application/json")
			.body(Body::from(body.to_string()))
			.unwrap();
		self.send(request).await
	}

	async fn status(&mut self) -> Value {
		let request = self.request("GET", "").body(Body::empty()).unwrap();
		let (status, body) = self.send(request).await;
		assert_eq!(status, StatusCode::OK);
		body
	}

	async fn link(&self) -> String {
		let text = Command::Link(url()).run(&self.store).await.unwrap();
		let page = Url::parse(text.lines().next().unwrap()).unwrap();
		assert_eq!(page.path(), "/enrol");
		page.fragment().unwrap().to_owned()
	}

	async fn enrol(&mut self, token: &str, name: &str, key: &mut SoftKey) -> StatusCode {
		let start = json!({ "token": token, "name": name });
		let (status, started) = self.post("/link/start", start).await;
		if status != StatusCode::OK {
			return status;
		}
		let credential = key.register(&started["options"]);
		let finish = json!({
			"token": token, "ceremony": started["ceremony"], "credential": credential,
		});
		self.post("/link/finish", finish).await.0
	}

	async fn sign_in(&mut self, key: &SoftKey) -> StatusCode {
		let (status, started) = self.post("/login/start", json!({})).await;
		assert_eq!(status, StatusCode::OK);
		let credential = key.sign(&started["options"]);
		let finish = json!({ "ceremony": started["ceremony"], "credential": credential });
		self.post("/login/finish", finish).await.0
	}

	async fn add(&mut self, name: &str, key: &mut SoftKey) -> (StatusCode, Value) {
		let (status, started) = self.post("/add/start", json!({ "name": name })).await;
		if status != StatusCode::OK {
			return (status, started);
		}
		let credential = key.register(&started["options"]);
		let finish = json!({ "ceremony": started["ceremony"], "credential": credential });
		self.post("/add/finish", finish).await
	}

	/// Moves the sign-in of every session into the past.
	async fn wait(&self, seconds: u64) {
		self.store
			.change(move |state| {
				for session in &mut state.sessions {
					session.signed_in_at -= seconds;
					session.expires_at -= seconds;
				}
			})
			.await
			.unwrap();
	}
}

/// A browser with one passkey, signed in with it.
async fn signed_in() -> (Browser, SoftKey) {
	let mut browser = Browser::new();
	let mut key = SoftKey::new(1, ORIGIN);
	let token = browser.link().await;
	assert_eq!(
		browser.enrol(&token, "Phone", &mut key).await,
		StatusCode::NO_CONTENT
	);
	assert_eq!(browser.sign_in(&key).await, StatusCode::NO_CONTENT);
	(browser, key)
}

#[tokio::test]
async fn a_link_adds_the_first_passkey_and_the_passkey_signs_in() {
	let mut browser = Browser::new();
	let mut key = SoftKey::new(1, ORIGIN);
	assert_eq!(
		browser.status().await,
		json!({ "ready": false, "signedIn": false, "passkeys": [] })
	);
	let token = browser.link().await;
	assert_eq!(
		browser.post("/link", json!({ "token": token })).await.0,
		StatusCode::NO_CONTENT
	);
	assert_eq!(
		browser.enrol(&token, " Phone ", &mut key).await,
		StatusCode::NO_CONTENT
	);
	assert_eq!(browser.cookie, None, "the link signs nobody in");
	assert_eq!(
		browser.status().await,
		json!({ "ready": true, "signedIn": false, "passkeys": [] }),
		"without a session the list stays closed"
	);
	assert_eq!(browser.sign_in(&key).await, StatusCode::NO_CONTENT);
	let status = browser.status().await;
	assert_eq!(status["passkeys"][0]["name"], "Phone");
	assert_eq!(status["passkeys"][0]["current"], true);
	assert!(status["passkeys"][0]["lastUsedAt"].is_u64());

	let cookie = browser.cookie.clone();
	assert_eq!(
		browser.post("/logout", json!({})).await.0,
		StatusCode::NO_CONTENT
	);
	assert_eq!(browser.cookie, None);
	browser.cookie = cookie;
	assert_eq!(
		browser.status().await["signedIn"],
		false,
		"the old cookie opens nothing"
	);
}

#[tokio::test]
async fn a_link_works_once_and_not_after_it_was_replaced_ended_or_ran_out() {
	let mut browser = Browser::new();
	let first = browser.link().await;
	let second = browser.link().await;
	let refused = StatusCode::UNAUTHORIZED;
	assert_eq!(
		browser
			.enrol(&first, "A", &mut SoftKey::new(1, ORIGIN))
			.await,
		refused
	);
	let done = browser
		.enrol(&second, "A", &mut SoftKey::new(1, ORIGIN))
		.await;
	assert_eq!(done, StatusCode::NO_CONTENT);
	assert_eq!(
		browser
			.enrol(&second, "B", &mut SoftKey::new(2, ORIGIN))
			.await,
		refused
	);

	let ended = browser.link().await;
	Command::EndLink.run(&browser.store).await.unwrap();
	assert_eq!(
		browser.post("/link", json!({ "token": ended })).await.0,
		refused
	);

	let token = browser.link().await;
	browser
		.store
		.change(|state| state.link.as_mut().unwrap().expires_at = now())
		.await
		.unwrap();
	assert_eq!(
		browser.post("/link", json!({ "token": token })).await.0,
		refused
	);
	assert_eq!(browser.store.read().await.unwrap().passkeys.len(), 1);
}

#[tokio::test]
async fn a_link_used_up_or_ended_at_the_last_moment_adds_nothing() {
	let used_up: Meanwhile = Box::new(|state| state.link = None);
	let ran_out: Meanwhile = Box::new(|state| state.link.as_mut().unwrap().expires_at = now());
	for meanwhile in [used_up, ran_out] {
		let mut browser = Browser::new();
		let token = browser.link().await;
		let start = json!({ "token": token, "name": "Phone" });
		let (_, started) = browser.post("/link/start", start).await;
		let credential = SoftKey::new(1, ORIGIN).register(&started["options"]);
		*browser.store.meanwhile.lock().unwrap() = Some(meanwhile);
		let finish = json!({
			"token": token, "ceremony": started["ceremony"], "credential": credential,
		});
		let (status, _) = browser.post("/link/finish", finish).await;
		assert_eq!(status, StatusCode::UNAUTHORIZED);
		assert!(
			browser.store.meanwhile.lock().unwrap().is_none(),
			"it got as far as the change"
		);
		assert!(browser.store.read().await.unwrap().passkeys.is_empty());
	}
}

#[tokio::test]
async fn a_ceremony_belongs_to_the_link_it_was_started_with() {
	let mut browser = Browser::new();
	let old = browser.link().await;
	let (_, started) = browser
		.post("/link/start", json!({ "token": old, "name": "Phone" }))
		.await;
	let new = browser.link().await;
	let credential = SoftKey::new(1, ORIGIN).register(&started["options"]);
	let finish = json!({ "token": new, "ceremony": started["ceremony"], "credential": credential });
	assert_eq!(
		browser.post("/link/finish", finish).await.0,
		StatusCode::UNAUTHORIZED
	);
	assert!(browser.store.read().await.unwrap().passkeys.is_empty());
}

#[tokio::test]
async fn changes_need_a_session_with_a_sign_in_of_the_last_ten_minutes() {
	let (mut browser, key) = signed_in().await;
	let changes = [
		("/add/start", json!({ "name": "Laptop" })),
		("/remove", json!({ "id": 1 })),
	];
	browser.wait(601).await;
	for (path, body) in &changes {
		let (status, answer) = browser.post(path, body.clone()).await;
		assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
		assert_eq!(answer["code"], "step_up_required", "{path}");
	}
	let cookie = browser.cookie.take();
	for (path, body) in &changes {
		let (status, _) = browser.post(path, body.clone()).await;
		assert_eq!(status, StatusCode::UNAUTHORIZED, "{path} without a session");
	}
	browser.cookie = cookie;
	assert_eq!(browser.sign_in(&key).await, StatusCode::NO_CONTENT);
	let sessions = browser.store.read().await.unwrap().sessions.len();
	assert_eq!(sessions, 1, "the new session replaces the old one");
	let mut second = SoftKey::new(2, ORIGIN);
	assert_eq!(
		browser.add("Laptop", &mut second).await.0,
		StatusCode::NO_CONTENT
	);
}

#[tokio::test]
async fn a_second_passkey_ends_an_open_link_and_a_removed_one_ends_its_sessions() {
	let (mut browser, first) = signed_in().await;
	let link = browser.link().await;
	let mut second = SoftKey::new(2, ORIGIN);
	assert_eq!(
		browser.add("Phone", &mut second).await.0,
		StatusCode::CONFLICT,
		"name taken"
	);
	assert_eq!(
		browser.add("Laptop", &mut second).await.0,
		StatusCode::NO_CONTENT
	);
	assert_eq!(
		browser.post("/link", json!({ "token": link })).await.0,
		StatusCode::UNAUTHORIZED
	);
	assert_eq!(
		browser.add("Again", &mut second).await.0,
		StatusCode::UNAUTHORIZED
	);
	assert_eq!(browser.store.read().await.unwrap().passkeys.len(), 2);

	let own = browser.cookie.clone();
	browser.cookie = None;
	assert_eq!(browser.sign_in(&second).await, StatusCode::NO_CONTENT);
	assert_eq!(
		browser.post("/remove", json!({ "id": 1 })).await.0,
		StatusCode::NO_CONTENT
	);
	assert_eq!(browser.status().await["signedIn"], true);
	browser.cookie = own;
	assert_eq!(
		browser.status().await["signedIn"],
		false,
		"its session went with it"
	);
	assert_eq!(browser.sign_in(&first).await, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_session_that_ends_during_the_dialog_adds_nothing() {
	let (mut browser, _) = signed_in().await;
	let (_, started) = browser
		.post("/add/start", json!({ "name": "Laptop" }))
		.await;
	let credential = SoftKey::new(2, ORIGIN).register(&started["options"]);
	*browser.store.meanwhile.lock().unwrap() = Some(Box::new(|state| state.sessions.clear()));
	let finish = json!({ "ceremony": started["ceremony"], "credential": credential });
	assert_eq!(
		browser.post("/add/finish", finish).await.0,
		StatusCode::UNAUTHORIZED
	);
	assert_eq!(browser.store.read().await.unwrap().passkeys.len(), 1);
}

#[tokio::test]
async fn a_session_runs_out_after_thirty_days_unless_it_is_used() {
	let (mut browser, _) = signed_in().await;
	browser.wait(20 * 86_400).await;
	assert_eq!(browser.status().await["signedIn"], true);
	let state = browser.store.read().await.unwrap();
	assert!(
		state.sessions[0].expires_at > now() + SESSION_SECONDS - 60,
		"extended"
	);
	assert!(
		state.sessions[0].signed_in_at < now() - 19 * 86_400,
		"no new sign-in"
	);
	browser.wait(SESSION_SECONDS).await;
	assert_eq!(browser.status().await["signedIn"], false);
}

#[tokio::test]
async fn a_session_in_use_still_ends_half_a_year_after_its_sign_in() {
	let (mut browser, _) = signed_in().await;
	for day in (0..180).step_by(20) {
		assert_eq!(browser.status().await["signedIn"], true, "day {day}");
		browser.wait(20 * 86_400).await;
	}
	assert_eq!(browser.status().await["signedIn"], false);
}

#[tokio::test]
async fn foreign_pages_and_other_bodies_are_refused() {
	let browser = Browser::new();
	let token = browser.link().await;
	let body = json!({ "token": token }).to_string();
	let forms = [
		(
			vec![("content-type", "application/json")],
			StatusCode::FORBIDDEN,
		),
		(
			vec![
				("content-type", "application/json"),
				("origin", "https://evil.example"),
			],
			StatusCode::FORBIDDEN,
		),
		(
			vec![
				("content-type", "application/json"),
				("origin", ORIGIN),
				("sec-fetch-site", "same-site"),
			],
			StatusCode::FORBIDDEN,
		),
		(
			vec![("content-type", "text/plain"), ("origin", ORIGIN)],
			StatusCode::BAD_REQUEST,
		),
	];
	for (headers, expected) in forms {
		let mut request = Request::post("/auth/passkey/link");
		for (name, value) in &headers {
			request = request.header(*name, *value);
		}
		let answer = browser
			.app
			.clone()
			.oneshot(request.body(Body::from(body.clone())).unwrap());
		assert_eq!(answer.await.unwrap().status(), expected, "{headers:?}");
	}
}

#[tokio::test]
async fn a_key_of_another_site_or_nobody_gets_no_session_and_no_reason() {
	let (mut browser, _) = signed_in().await;
	browser.cookie = None;
	let (_, started) = browser.post("/login/start", json!({})).await;
	let credential = SoftKey::new(9, ORIGIN).sign(&started["options"]);
	let finish = json!({ "ceremony": started["ceremony"], "credential": credential });
	let answer = browser.post("/login/finish", finish.clone()).await;
	assert_eq!(
		answer,
		(StatusCode::UNAUTHORIZED, json!({ "error": "refused" }))
	);
	assert_eq!(
		browser.post("/login/finish", finish).await.0,
		StatusCode::UNAUTHORIZED,
		"used"
	);
	assert_eq!(browser.cookie, None);
}

#[tokio::test]
async fn guessing_is_stopped_per_address() {
	let mut browser = Browser::new();
	let token = browser.link().await;
	for _ in 0..20 {
		let (status, _) = browser.post("/link", json!({ "token": "guess" })).await;
		assert_eq!(status, StatusCode::UNAUTHORIZED);
	}
	let blocked = browser.post("/link", json!({ "token": token })).await;
	assert_eq!(blocked.0, StatusCode::TOO_MANY_REQUESTS);
	let elsewhere = browser
		.request("POST", "/link")
		.header("origin", ORIGIN)
		.header("content-type", "application/json")
		.header("x-forwarded-for", "192.0.2.1, 192.0.2.7")
		.body(Body::from(json!({ "token": token }).to_string()))
		.unwrap();
	assert_eq!(browser.send(elsewhere).await.0, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn the_file_store_takes_turns_and_keeps_no_token() {
	let dir = std::env::temp_dir().join(format!("kagi-owner-{}", crate::state::token().unwrap().0));
	std::fs::create_dir(&dir).unwrap();
	let path = dir.join("passkeys.json");
	assert!(
		FileStore::new(&path)
			.read()
			.await
			.unwrap()
			.passkeys
			.is_empty()
	);
	let mut all = tokio::task::JoinSet::new();
	for _ in 0..40 {
		let store = FileStore::new(&path);
		all.spawn(async move { store.change(|state| state.last_id += 1).await.unwrap() });
	}
	all.join_all().await;
	let store = FileStore::new(&path);
	assert_eq!(store.read().await.unwrap().last_id, 40);
	let text = Command::Link(url()).run(&store).await.unwrap();
	let token = text.lines().next().unwrap().rsplit('#').next().unwrap();
	let kept = std::fs::read_to_string(&path).unwrap();
	assert!(!kept.contains(token) && kept.contains(&hash(token)));
	#[cfg(unix)]
	{
		use std::os::unix::fs::PermissionsExt;
		assert_eq!(
			std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
			0o600
		);
	}
	std::fs::write(&path, "not json").unwrap();
	assert!(
		store.read().await.is_err(),
		"a damaged file is never taken for an empty one"
	);
	assert!(store.change(|_| ()).await.is_err());
	assert_eq!(std::fs::read_to_string(&path).unwrap(), "not json");
	std::fs::remove_dir_all(&dir).unwrap();
}

#[tokio::test]
async fn the_command_lists_and_removes() {
	let (browser, _) = signed_in().await;
	let run = async |command: Command| command.run(&browser.store).await.unwrap();
	assert_eq!(
		run(Command::List).await,
		"1  Phone  added 0 days ago, used 0 days ago\n1 passkeys, no link open"
	);
	browser
		.store
		.change(|s| {
			s.link = Some(Link {
				token_sha256: String::new(),
				expires_at: now() + 9,
			})
		})
		.await
		.unwrap();
	assert!(run(Command::List).await.ends_with("one link open"));
	assert_eq!(run(Command::EndLink).await, "The link no longer works.");
	assert_eq!(run(Command::EndLink).await, "No link was open.");
	assert_eq!(run(Command::Remove(1)).await, "Removed.");
	assert_eq!(run(Command::Remove(1)).await, "No such passkey.");
	assert!(browser.store.read().await.unwrap().sessions.is_empty());
}

#[tokio::test]
async fn off_answers_404_on_every_route() {
	let app: Router = crate::off();
	for path in ["", "/", "/login/start"] {
		let request = Request::get(format!("/auth/passkey{path}"))
			.body(Body::empty())
			.unwrap();
		assert_eq!(
			app.clone().oneshot(request).await.unwrap().status(),
			StatusCode::NOT_FOUND
		);
	}
}

#[test]
fn a_bad_name_or_address_is_refused_at_the_start() {
	for app in ["", "My App", "a;b"] {
		assert!(
			Owner::new(app, &url(), MemoryStore::default()).is_err(),
			"{app}"
		);
	}
	let plain = Url::parse("http://app.example").unwrap();
	assert!(Owner::new("app", &plain, MemoryStore::default()).is_err());
}

const VERIFIER: &str = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
const CHALLENGE: &str = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

/// A signed-in browser on a site whose app may sign in.
async fn with_app() -> (Browser, SoftKey) {
	let (mut browser, key) = signed_in().await;
	browser.app = Owner::new("app", &url(), browser.store.clone())
		.unwrap()
		.with_app(Url::parse("myapp://signed-in").unwrap())
		.router();
	(browser, key)
}

impl Browser {
	async fn code(&mut self, name: &str) -> String {
		let start = json!({ "challenge": CHALLENGE, "name": name });
		let (status, answer) = self.post("/app/start", start).await;
		assert_eq!(status, StatusCode::OK);
		let address = answer["address"].as_str().unwrap();
		let code = address.strip_prefix("myapp://signed-in?code=").unwrap();
		code.to_owned()
	}

	/// As the app sends it: no cookie, no page it comes from.
	async fn app_sends(
		&mut self,
		method: &str,
		path: &str,
		login: Option<&str>,
		body: Value,
	) -> (StatusCode, Value) {
		let mut request = Request::builder()
			.method(method)
			.uri(format!("/auth/passkey{path}"))
			.header("content-type", "application/json");
		if let Some(login) = login {
			request = request.header("authorization", format!("Bearer {login}"));
		}
		self.send(request.body(Body::from(body.to_string())).unwrap())
			.await
	}

	async fn trade(&mut self, code: &str, verifier: &str) -> (StatusCode, Value) {
		let body = json!({ "code": code, "verifier": verifier });
		self.app_sends("POST", "/app/finish", None, body).await
	}

	async fn app_login(&mut self, name: &str) -> String {
		let code = self.code(name).await;
		let (status, answer) = self.trade(&code, VERIFIER).await;
		assert_eq!(status, StatusCode::OK);
		answer["token"].as_str().unwrap().to_owned()
	}

	async fn check(&mut self, login: Option<&str>) -> StatusCode {
		self.app_sends("GET", "/app/check", login, json!({}))
			.await
			.0
	}
}

#[tokio::test]
async fn an_app_signs_in_with_a_code_that_works_once_and_only_for_it() {
	let (mut browser, _) = with_app().await;
	let code = browser.code("Fold").await;
	let refused = StatusCode::UNAUTHORIZED;
	assert_eq!(
		browser.trade(&code, "another app's verifier").await.0,
		refused
	);
	assert_eq!(
		browser.trade(&code, VERIFIER).await.0,
		refused,
		"a wrong try uses the code up"
	);
	let code = browser.code("Fold").await;
	let (status, answer) = browser.trade(&code, VERIFIER).await;
	assert_eq!(status, StatusCode::OK);
	assert_eq!(browser.trade(&code, VERIFIER).await.0, refused);

	let login = answer["token"].as_str().unwrap();
	assert_eq!(browser.check(Some(login)).await, StatusCode::NO_CONTENT);
	assert_eq!(browser.check(None).await, refused);
	assert_eq!(browser.check(Some(&code)).await, refused);
	let state = browser.store.read().await.unwrap();
	assert!(!serde_json::to_string(&state).unwrap().contains(login));
}

#[tokio::test]
async fn a_code_needs_a_recent_sign_in_that_still_holds_when_it_is_used() {
	let (mut browser, _) = with_app().await;
	let code = browser.code("Fold").await;
	browser.post("/logout", json!({})).await;
	let refused = StatusCode::UNAUTHORIZED;
	assert_eq!(browser.trade(&code, VERIFIER).await.0, refused);

	let start = json!({ "challenge": CHALLENGE, "name": "Fold" });
	assert_eq!(browser.post("/app/start", start.clone()).await.0, refused);
	let (mut browser, _) = with_app().await;
	browser.wait(601).await;
	assert_eq!(
		browser.post("/app/start", start).await.0,
		StatusCode::FORBIDDEN
	);
}

#[tokio::test]
async fn an_app_can_be_signed_out_from_both_sides_and_goes_with_its_passkey() {
	let (mut browser, _) = with_app().await;
	let (fold, tablet) = (
		browser.app_login("Fold").await,
		browser.app_login("Tablet").await,
	);
	let apps = browser.status().await["apps"].clone();
	assert_eq!(apps[0]["name"], "Fold");
	assert_eq!(apps[1]["name"], "Tablet");

	browser.wait(601).await;
	let id = apps[0]["id"].clone();
	assert_eq!(
		browser.post("/app/remove", json!({ "id": id })).await.0,
		StatusCode::NO_CONTENT
	);
	let refused = StatusCode::UNAUTHORIZED;
	assert_eq!(browser.check(Some(&fold)).await, refused);
	assert_eq!(browser.check(Some(&tablet)).await, StatusCode::NO_CONTENT);
	browser
		.app_sends("POST", "/app/end", Some(&tablet), json!({}))
		.await;
	assert_eq!(browser.check(Some(&tablet)).await, refused);

	let (mut browser, _) = with_app().await;
	let login = browser.app_login("Fold").await;
	Command::Remove(1).run(&browser.store).await.unwrap();
	assert_eq!(browser.check(Some(&login)).await, refused);
}

#[tokio::test]
async fn an_app_in_use_stays_signed_in_until_the_longest_time() {
	let (mut browser, _) = with_app().await;
	let login = browser.app_login("Fold").await;
	let age = |seconds: u64| {
		move |state: &mut State| {
			let device = &mut state.devices[0];
			device.signed_in_at -= seconds;
			device.last_used_at -= seconds;
			device.expires_at -= seconds;
		}
	};
	for _ in 0..8 {
		browser
			.store
			.change(age(SESSION_SECONDS - 60 * 60))
			.await
			.unwrap();
		let holds = browser.check(Some(&login)).await;
		let device = browser.store.read().await.unwrap().devices[0].clone();
		if holds == StatusCode::UNAUTHORIZED {
			assert!(now() - device.signed_in_at >= 179 * 24 * 60 * 60);
			return;
		}
	}
	panic!("it never ended");
}

#[tokio::test]
async fn a_site_without_an_app_has_none_of_this() {
	let (mut browser, _) = signed_in().await;
	assert_eq!(browser.status().await.get("apps"), None);
	let start = json!({ "challenge": CHALLENGE, "name": "Fold" });
	assert_eq!(
		browser.post("/app/start", start).await.0,
		StatusCode::NOT_FOUND
	);
	assert_eq!(
		browser.trade("code", VERIFIER).await.0,
		StatusCode::NOT_FOUND
	);
	assert_eq!(browser.check(Some("login")).await, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn only_the_routes_of_the_app_itself_do_without_the_page() {
	let (mut browser, _) = with_app().await;
	for path in ["/app/start", "/app/remove", "/remove"] {
		let (status, _) = browser.app_sends("POST", path, None, json!({})).await;
		assert_eq!(status, StatusCode::FORBIDDEN, "{path}");
	}
	for challenge in ["short", VERIFIER, ""] {
		let start = json!({ "challenge": challenge, "name": "Fold" });
		let expected = if challenge == VERIFIER {
			StatusCode::OK
		} else {
			StatusCode::BAD_REQUEST
		};
		assert_eq!(browser.post("/app/start", start).await.0, expected);
	}
}

#[tokio::test]
async fn a_made_up_login_or_cookie_never_reaches_a_write() {
	let (mut browser, _) = with_app().await;
	let login = browser.app_login("Fold").await;
	*browser.store.meanwhile.lock().unwrap() = Some(Box::new(|_| {}));
	let end = browser.app_sends("POST", "/app/end", Some("made up"), json!({}));
	assert_eq!(end.await.0, StatusCode::NO_CONTENT);
	browser.cookie = Some("__Host-app_session=made-up".into());
	let remove = browser.post("/app/remove", json!({ "id": 1 })).await.0;
	assert_eq!(remove, StatusCode::UNAUTHORIZED);
	assert!(browser.store.meanwhile.lock().unwrap().is_some());
	assert_eq!(browser.check(Some(&login)).await, StatusCode::NO_CONTENT);
}

#[tokio::test]
async fn a_link_lives_as_long_as_the_app_says() {
	let mut browser = Browser::new();
	let link = |minutes: u64| Command::LinkFor(url(), Duration::from_secs(minutes * 60));
	let text = link(15).run(&browser.store).await.unwrap();
	assert!(text.contains("Good once, for 15 minutes."), "{text}");
	let left = browser.store.read().await.unwrap().link.unwrap().expires_at - now();
	assert!((14 * 60..=15 * 60).contains(&left), "{left}");
	let page = Url::parse(text.lines().next().unwrap()).unwrap();
	let token = page.fragment().unwrap().to_owned();

	let link = |minutes: u64| Command::LinkFor(url(), Duration::from_secs(minutes * 60));
	assert!(link(0).run(&browser.store).await.is_err());
	assert_eq!(
		browser
			.enrol(&token, "Phone", &mut SoftKey::new(1, ORIGIN))
			.await,
		StatusCode::NO_CONTENT,
		"a refused link leaves the open one alone"
	);
	let text = Command::Link(url()).run(&browser.store).await.unwrap();
	assert!(text.contains("Good once, for 24 hours."), "{text}");
}

#[tokio::test]
async fn signing_out_everywhere_ends_every_session_and_app() {
	let (mut browser, key) = with_app().await;
	let first = browser.cookie.clone();
	let login = browser.app_login("Fold").await;
	browser.cookie = None;
	assert_eq!(browser.sign_in(&key).await, StatusCode::NO_CONTENT);
	let second = browser.cookie.clone();
	assert_ne!(first, second);

	browser.cookie = None;
	let everywhere = "/logout/everywhere";
	assert_eq!(
		browser.post(everywhere, json!({})).await.0,
		StatusCode::UNAUTHORIZED
	);
	browser.cookie = first.clone();
	assert_eq!(browser.status().await["signedIn"], true, "nobody asked yet");
	browser.wait(601).await;
	assert_eq!(
		browser.post(everywhere, json!({})).await.0,
		StatusCode::NO_CONTENT,
		"an older session may: it only takes access away"
	);
	assert_eq!(browser.cookie, None);
	for cookie in [first, second] {
		browser.cookie = cookie;
		assert_eq!(browser.status().await["signedIn"], false);
	}
	assert_eq!(browser.check(Some(&login)).await, StatusCode::UNAUTHORIZED);
	assert_eq!(browser.store.read().await.unwrap().passkeys.len(), 1);
}

fn sent(cookie: Option<&str>, origin: Option<&str>, site: Option<&str>) -> HeaderMap {
	let mut headers = HeaderMap::new();
	for (name, value) in [
		("cookie", cookie),
		("origin", origin),
		("sec-fetch-site", site),
	] {
		if let Some(value) = value {
			headers.insert(name, value.parse().unwrap());
		}
	}
	headers
}

#[tokio::test]
async fn the_gate_wants_a_session_and_for_a_change_also_the_own_page() {
	let (browser, _) = signed_in().await;
	let owner = Owner::new("app", &url(), browser.store.clone()).unwrap();
	let (_, gate): (Router, Gate<Both>) = owner.router_and_gate();
	let cookie = browser.cookie.as_deref();
	let made_up = Some("__Host-app_session=made-up");
	let (own, same) = (Some(ORIGIN), Some("same-origin"));

	for method in [Method::GET, Method::HEAD] {
		let check = async |headers: HeaderMap| gate.check(&method, &headers).await;
		assert_eq!(check(sent(cookie, None, None)).await, Ok(()));
		assert_eq!(check(sent(None, own, same)).await, Err(Closed::SignedOut));
		assert_eq!(
			check(sent(made_up, own, same)).await,
			Err(Closed::SignedOut)
		);
	}
	for method in [Method::POST, Method::PUT, Method::PATCH, Method::DELETE] {
		let check = async |headers: HeaderMap| gate.check(&method, &headers).await;
		assert_eq!(check(sent(cookie, own, same)).await, Ok(()));
		assert_eq!(check(sent(None, own, same)).await, Err(Closed::SignedOut));
		assert_eq!(
			check(sent(made_up, own, same)).await,
			Err(Closed::SignedOut)
		);
		for (origin, site) in [
			(None, None),
			(None, same),
			(Some("https://evil.example"), None),
			(Some("https://sub.app.example"), same),
			(Some("null"), same),
			(own, Some("same-site")),
			(own, Some("cross-site")),
		] {
			assert_eq!(
				check(sent(cookie, origin, site)).await,
				Err(Closed::ForeignPage),
				"{method} {origin:?} {site:?}"
			);
		}
	}
	browser.wait(SESSION_SECONDS + 1).await;
	assert_eq!(
		gate.check(&Method::GET, &sent(cookie, None, None)).await,
		Err(Closed::SignedOut),
		"it ran out"
	);
}

struct Broken;

impl Store for Broken {
	async fn read(&self) -> Result<State, StoreError> {
		Err("away".into())
	}

	async fn change<T, F>(&self, _: F) -> Result<T, StoreError>
	where
		T: Send + 'static,
		F: FnOnce(&mut State) -> T + Send + 'static,
	{
		Err("away".into())
	}
}

#[tokio::test]
async fn the_gate_stays_closed_while_the_store_is_away() {
	let owner = Owner::new("app", &url(), Broken).unwrap();
	let (_, gate): (Router, Gate<Broken>) = owner.router_and_gate();
	let headers = sent(Some("__Host-app_session=x"), Some(ORIGIN), None);
	assert_eq!(
		gate.check(&Method::GET, &headers).await,
		Err(Closed::Unknown)
	);
}
