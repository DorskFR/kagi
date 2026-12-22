//! The Android apps that may use a site's passkeys, from one setting.

use std::str::FromStr;

use serde_json::{Value, json};

/// An Android app, named by its package and the SHA-256 of its signing certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AndroidApp {
	package: String,
	certificate: [u8; 32],
}

impl AndroidApp {
	#[must_use]
	pub fn package(&self) -> &str {
		&self.package
	}

	#[must_use]
	pub const fn certificate(&self) -> &[u8; 32] {
		&self.certificate
	}

	fn fingerprint(&self) -> String {
		self.certificate.map(|byte| format!("{byte:02X}")).join(":")
	}
}

impl FromStr for AndroidApp {
	type Err = String;

	/// `package=AA:BB:…`, the fingerprint as `apksigner` or `keytool` prints it, colons optional.
	fn from_str(entry: &str) -> Result<Self, String> {
		let (package, fingerprint) = entry
			.split_once('=')
			.ok_or_else(|| format!("{entry}: expected package=SHA-256 fingerprint"))?;
		let package = package.trim();
		let segment = |s: &str| {
			s.starts_with(|c: char| c.is_ascii_alphabetic())
				&& s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
		};
		if !package.contains('.') || !package.split('.').all(segment) {
			return Err(format!("{package}: not an Android package name"));
		}
		let certificate = decode(&fingerprint.trim().replace(':', ""))
			.ok_or_else(|| format!("{package}: the fingerprint must be 32 bytes in hex"))?;
		Ok(Self {
			package: package.to_owned(),
			certificate,
		})
	}
}

/// Reads the setting that lists a site's Android apps: `package=fingerprint` entries, separated by
/// commas. An empty setting names none.
pub fn parse_android_apps(raw: &str) -> Result<Vec<AndroidApp>, String> {
	raw.split(',')
		.map(str::trim)
		.filter(|entry| !entry.is_empty())
		.map(str::parse)
		.collect()
}

/// The JSON body of `/.well-known/assetlinks.json`, to serve without a login: Android gives an app the site's passkeys and
/// links only when the site names it there.
#[must_use]
pub fn asset_links(apps: &[AndroidApp]) -> Value {
	apps.iter()
		.map(|app| {
			json!({
				"relation": [
					"delegate_permission/common.handle_all_urls",
					"delegate_permission/common.get_login_creds",
				],
				"target": {
					"namespace": "android_app",
					"package_name": app.package,
					"sha256_cert_fingerprints": [app.fingerprint()],
				},
			})
		})
		.collect()
}

fn decode(hex: &str) -> Option<[u8; 32]> {
	if hex.len() != 64 || !hex.bytes().all(|digit| digit.is_ascii_hexdigit()) {
		return None;
	}
	let mut bytes = [0; 32];
	for (index, byte) in bytes.iter_mut().enumerate() {
		*byte = u8::from_str_radix(&hex[index * 2..index * 2 + 2], 16).ok()?;
	}
	Some(bytes)
}

#[cfg(test)]
mod tests {
	use super::*;

	const FINGERPRINT: &str = "00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:\
                               00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF";

	#[test]
	fn an_app_is_its_package_and_certificate() {
		let apps = parse_android_apps(&format!(
			" org.example.app={FINGERPRINT} , org.example.beta={}, ",
			FINGERPRINT.replace(':', "").to_lowercase()
		))
		.unwrap();
		assert_eq!(apps.len(), 2);
		assert_eq!(apps[0].certificate()[..3], [0x00, 0x11, 0x22]);
		assert_eq!(apps[0].certificate(), apps[1].certificate());
		let links = asset_links(&apps);
		assert_eq!(links[1]["target"]["package_name"], "org.example.beta");
		assert_eq!(
			links[1]["target"]["sha256_cert_fingerprints"],
			json!([FINGERPRINT])
		);
	}

	#[test]
	fn a_setting_that_is_not_exactly_an_app_is_refused() {
		for bad in [
			"org.example.app".to_owned(),
			format!("={FINGERPRINT}"),
			format!("*={FINGERPRINT}"),
			format!("org.*={FINGERPRINT}"),
			format!("app={FINGERPRINT}"),
			format!("org..app={FINGERPRINT}"),
			"org.example.app=".to_owned(),
			"org.example.app=*".to_owned(),
			format!("org.example.app={}", &FINGERPRINT[..92]),
			format!("org.example.app={FINGERPRINT}:00"),
			format!("org.example.app={}", FINGERPRINT.replace("AA", "ZZ")),
			format!("org.example.app={}", FINGERPRINT.replace("AA", "+A")),
			format!("org.example.app={}", FINGERPRINT.replace("AA", "é")),
		] {
			assert!(parse_android_apps(&bad).is_err(), "{bad}");
		}
		assert_eq!(parse_android_apps("").unwrap(), []);
	}
}
