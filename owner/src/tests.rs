mod soft;

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{Request, StatusCode, header};
use http_body_util::BodyExt;
use kagi::{StoreError, Url};
use serde_json::{Value, json};
use soft::SoftKey;
use tower::ServiceExt;

use crate::state::{Link, SESSION_SECONDS, hash, now};
use crate::{Command, FileStore, MemoryStore, Owner, State, Store};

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

#[tokio::test]
async fn a_listed_android_app_signs_in_and_is_named_by_the_site() {
	let certificate = [7u8; 32];
	let fingerprint = vec!["07"; 32].join(":");
	let apps = kagi::parse_android_apps(&format!("dev.example.app={fingerprint}")).unwrap();
	let store = Both::default();
	let owner = Owner::with_android_apps("app", &url(), &apps, store.clone()).unwrap();
	let mut browser = Browser {
		app: owner.router(),
		store,
		cookie: None,
	};
	let mut key = SoftKey::new(1, &kagi::android_origin(&certificate));
	let token = browser.link().await;
	assert_eq!(
		browser.enrol(&token, "Phone", &mut key).await,
		StatusCode::NO_CONTENT
	);
	assert_eq!(browser.sign_in(&key).await, StatusCode::NO_CONTENT);
	let request = Request::get("/.well-known/assetlinks.json")
		.body(Body::empty())
		.unwrap();
	let answer = browser.app.clone().oneshot(request).await.unwrap();
	assert_eq!(answer.status(), StatusCode::OK);
}
