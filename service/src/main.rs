mod verify;

use std::env;
use std::error::Error;
use std::process::ExitCode;

use axum::Router;
use axum::routing::get;
use kagi_owner::kagi::Url;
use kagi_owner::{Command, FileStore, Owner, off};
use tokio::net::TcpListener;
use tokio::signal::unix::{SignalKind, signal};

const USAGE: &str = "\
kagi-service [serve]       answer /auth/passkey
kagi-service verify        check passkeys for an app that has accounts and keeps the passkeys itself
kagi-service link          print the link that adds a passkey: good once, 24 hours, a secret
kagi-service link --end    end the open link
kagi-service list          show the passkeys
kagi-service remove ID     remove a passkey and end its sessions
kagi-service remove-app ID sign an app out

KAGI_APP     name of the app: lowercase letters, digits and dashes
KAGI_URL     where the app is opened, such as https://app.example
KAGI_STATE   the file that keeps everything
KAGI_CALLBACK  lets an app sign in through the browser: the address that opens it, such as
               myapp://signed-in
KAGI_LISTEN  address to serve on, 0.0.0.0:8099 by default; 127.0.0.1:8099 for verify, which takes
             whoever reaches it for the app

verify needs KAGI_APP and KAGI_URL only";

type Result<T> = std::result::Result<T, Box<dyn Error + Send + Sync>>;

#[derive(Debug, PartialEq, Eq)]
enum Task {
	Serve,
	Verify,
	Link,
	Other(Command),
}

fn task(words: &[&str]) -> Option<Task> {
	Some(match words {
		[] | ["serve"] => Task::Serve,
		["verify"] => Task::Verify,
		["link"] => Task::Link,
		["link", "--end"] => Task::Other(Command::EndLink),
		["list"] => Task::Other(Command::List),
		["remove", id] => Task::Other(Command::Remove(id.parse().ok()?)),
		["remove-app", id] => Task::Other(Command::RemoveApp(id.parse().ok()?)),
		_ => return None,
	})
}

fn setting(name: &str) -> Result<String> {
	env::var(name).map_err(|_| format!("{name} is not set").into())
}

fn passkeys() -> Result<Router> {
	let url = Url::parse(&setting("KAGI_URL")?)?;
	let store = FileStore::new(setting("KAGI_STATE")?);
	let mut owner = Owner::new(&setting("KAGI_APP")?, &url, store)?;
	if let Ok(callback) = env::var("KAGI_CALLBACK") {
		owner = owner.with_app(Url::parse(&callback)?);
	}
	Ok(owner.router())
}

fn verifier() -> Result<Router> {
	let url = Url::parse(&setting("KAGI_URL")?)?;
	Ok(verify::router(&setting("KAGI_APP")?, &url)?)
}

/// With a wrong setting it still runs, and answers 404: next to an app in one pod, a program that
/// keeps failing takes the app away with it.
async fn serve(routes: Result<Router>, address: &str) -> Result<()> {
	tracing_subscriber::fmt()
		.with_writer(std::io::stderr)
		.with_ansi(false)
		.init();
	let routes = routes.unwrap_or_else(|error| {
		tracing::error!(%error, "passkeys off");
		off()
	});
	let app = routes.route("/healthz", get(async || "ok"));
	let listen = env::var("KAGI_LISTEN").unwrap_or_else(|_| address.into());
	let listener = TcpListener::bind(&listen).await?;
	tracing::info!(listen, "serving");
	let mut end = signal(SignalKind::terminate())?;
	let ended = async move {
		end.recv().await;
	};
	axum::serve(listener, app)
		.with_graceful_shutdown(ended)
		.await?;
	Ok(())
}

async fn run(task: Task) -> Result<()> {
	let command = match task {
		Task::Serve => return serve(passkeys(), "0.0.0.0:8099").await,
		Task::Verify => return serve(verifier(), "127.0.0.1:8099").await,
		Task::Link => Command::Link(Url::parse(&setting("KAGI_URL")?)?),
		Task::Other(command) => command,
	};
	println!(
		"{}",
		command.run(&FileStore::new(setting("KAGI_STATE")?)).await?
	);
	Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
	let words: Vec<String> = env::args().skip(1).collect();
	let words: Vec<&str> = words.iter().map(String::as_str).collect();
	let Some(task) = task(&words) else {
		eprintln!("{USAGE}");
		return ExitCode::from(2);
	};
	match run(task).await {
		Ok(()) => ExitCode::SUCCESS,
		Err(error) => {
			eprintln!("Error: {error}");
			ExitCode::FAILURE
		}
	}
}

#[cfg(test)]
mod tests {
	use super::*;

	#[test]
	fn unknown_words_run_nothing() {
		assert_eq!(task(&[]), Some(Task::Serve));
		assert_eq!(task(&["verify"]), Some(Task::Verify));
		assert_eq!(task(&["link"]), Some(Task::Link));
		assert_eq!(
			task(&["link", "--end"]),
			Some(Task::Other(Command::EndLink))
		);
		assert_eq!(
			task(&["remove", "3"]),
			Some(Task::Other(Command::Remove(3)))
		);
		for words in [
			&["remove"][..],
			&["remove", "all"],
			&["link", "--ende"],
			&["--help"],
		] {
			assert_eq!(task(words), None, "{words:?}");
		}
	}
}
