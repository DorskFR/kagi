use std::fs::{File, OpenOptions};
use std::io::{ErrorKind, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;

use kagi::StoreError;

use crate::{State, Store};

/// Keeps the state in one file, readable by its owner only. A lock file next to it lets the
/// running app and its command line take turns.
#[derive(Debug, Clone)]
pub struct FileStore(Arc<PathBuf>);

impl FileStore {
	pub fn new(path: impl Into<PathBuf>) -> Self {
		Self(Arc::new(path.into()))
	}
}

fn beside(path: &Path, suffix: &str) -> PathBuf {
	let mut name = path.as_os_str().to_owned();
	name.push(suffix);
	name.into()
}

fn private(path: &Path, options: &mut OpenOptions) -> std::io::Result<File> {
	#[cfg(unix)]
	{
		use std::os::unix::fs::OpenOptionsExt;
		options.mode(0o600);
	}
	options.write(true).open(path)
}

/// Whether replacing `path` by `next` would take it from another user: root running the command
/// line would leave a file the app can no longer read.
fn takes_over(path: &Path, next: &File) -> std::io::Result<bool> {
	#[cfg(unix)]
	{
		use std::os::unix::fs::MetadataExt;
		match path.metadata() {
			Ok(held) => return Ok(held.uid() != next.metadata()?.uid()),
			Err(e) if e.kind() != ErrorKind::NotFound => return Err(e),
			Err(_) => {}
		}
	}
	Ok(false)
}

fn folder(path: &Path) -> &Path {
	path.parent()
		.filter(|p| !p.as_os_str().is_empty())
		.unwrap_or(Path::new("."))
}

fn load(path: &Path) -> Result<State, StoreError> {
	match std::fs::read(path) {
		Ok(bytes) => Ok(serde_json::from_slice(&bytes)?),
		Err(e) if e.kind() == ErrorKind::NotFound => Ok(State::default()),
		Err(e) => Err(e.into()),
	}
}

fn save(path: &Path, state: &State) -> Result<(), StoreError> {
	let next = beside(path, ".next");
	match std::fs::remove_file(&next) {
		Err(e) if e.kind() != ErrorKind::NotFound => return Err(e.into()),
		_ => {}
	}
	let mut file = private(&next, OpenOptions::new().create_new(true))?;
	if takes_over(path, &file)? {
		std::fs::remove_file(&next)?;
		return Err(format!(
			"{} belongs to another user: run this as the app's",
			path.display()
		)
		.into());
	}
	file.write_all(&serde_json::to_vec(state)?)?;
	file.sync_all()?;
	std::fs::rename(&next, path)?;
	File::open(folder(path))?.sync_all()?;
	Ok(())
}

async fn blocking<T: Send + 'static>(
	work: impl FnOnce() -> Result<T, StoreError> + Send + 'static,
) -> Result<T, StoreError> {
	tokio::task::spawn_blocking(work).await?
}

impl Store for FileStore {
	async fn read(&self) -> Result<State, StoreError> {
		let path = Arc::clone(&self.0);
		blocking(move || load(&path)).await
	}

	async fn change<T, F>(&self, change: F) -> Result<T, StoreError>
	where
		T: Send + 'static,
		F: FnOnce(&mut State) -> T + Send + 'static,
	{
		let path = Arc::clone(&self.0);
		blocking(move || {
			let lock = private(
				&beside(&path, ".lock"),
				OpenOptions::new().create(true).truncate(false),
			)?;
			lock.lock()?;
			let mut state = load(&path)?;
			let result = change(&mut state);
			save(&path, &state)?;
			Ok(result)
		})
		.await
	}
}
