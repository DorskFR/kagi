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

/// Opens a file for its owner only. One made by another user, such as root running the command
/// line, is handed to the user who owns the folder: the app could not read it otherwise.
fn private(path: &Path, options: &mut OpenOptions) -> Result<File, StoreError> {
	#[cfg(unix)]
	{
		use std::os::unix::fs::{MetadataExt, OpenOptionsExt, fchown};
		let file = options.write(true).mode(0o600).open(path)?;
		let folder = folder(path).metadata()?;
		if file.metadata()?.uid() != folder.uid() {
			fchown(&file, Some(folder.uid()), Some(folder.gid()))?;
		}
		Ok(file)
	}
	#[cfg(not(unix))]
	Ok(options.write(true).open(path)?)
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
