use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{DerSignature, SigningKey};
use serde_cbor_2::Value as Cbor;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

fn b64(bytes: &[u8]) -> String {
	URL_SAFE_NO_PAD.encode(bytes)
}

/// A software ES256 authenticator that answers like a synced passkey.
pub struct SoftKey {
	key: SigningKey,
	id: Vec<u8>,
	handle: Vec<u8>,
	origin: String,
}

const FLAGS: u8 = 0x01 | 0x04 | 0x08 | 0x10;

impl SoftKey {
	pub fn new(id: u8, origin: &str) -> Self {
		Self {
			key: SigningKey::from_slice(&[id; 32]).unwrap(),
			id: vec![id; 16],
			handle: Vec::new(),
			origin: origin.to_owned(),
		}
	}

	fn client_data(&self, kind: &str, options: &Value) -> Vec<u8> {
		serde_json::to_vec(&json!({
			"type": kind,
			"challenge": options["challenge"],
			"origin": self.origin,
			"crossOrigin": false,
		}))
		.unwrap()
	}

	pub fn register(&mut self, options: &Value) -> Value {
		let options = &options["publicKey"];
		self.handle = URL_SAFE_NO_PAD
			.decode(options["user"]["id"].as_str().unwrap())
			.unwrap();
		let point = self.key.verifying_key().to_sec1_point(false);
		let cose = [
			(Cbor::Integer(1), Cbor::Integer(2)),
			(Cbor::Integer(3), Cbor::Integer(-7)),
			(Cbor::Integer(-1), Cbor::Integer(1)),
			(Cbor::Integer(-2), Cbor::Bytes(point.x().unwrap().to_vec())),
			(Cbor::Integer(-3), Cbor::Bytes(point.y().unwrap().to_vec())),
		];
		let mut auth = Sha256::digest(options["rp"]["id"].as_str().unwrap()).to_vec();
		auth.push(FLAGS | 0x40);
		auth.extend([0; 4 + 16]);
		auth.extend((self.id.len() as u16).to_be_bytes());
		auth.extend(&self.id);
		auth.extend(serde_cbor_2::to_vec(&Cbor::Map(cose.into_iter().collect())).unwrap());
		let object = [
			(Cbor::Text("fmt".into()), Cbor::Text("none".into())),
			(Cbor::Text("attStmt".into()), Cbor::Map(Default::default())),
			(Cbor::Text("authData".into()), Cbor::Bytes(auth)),
		];
		let object = serde_cbor_2::to_vec(&Cbor::Map(object.into_iter().collect())).unwrap();
		json!({
			"id": b64(&self.id),
			"rawId": b64(&self.id),
			"type": "public-key",
			"response": {
				"attestationObject": b64(&object),
				"clientDataJSON": b64(&self.client_data("webauthn.create", options)),
			},
			"clientExtensionResults": {},
		})
	}

	pub fn sign(&self, options: &Value) -> Value {
		let options = &options["publicKey"];
		let mut auth = Sha256::digest(options["rpId"].as_str().unwrap()).to_vec();
		auth.push(FLAGS);
		auth.extend([0; 4]);
		let client = self.client_data("webauthn.get", options);
		let mut signed = auth.clone();
		signed.extend(Sha256::digest(&client));
		let signature: DerSignature = self.key.sign(&signed);
		json!({
			"id": b64(&self.id),
			"rawId": b64(&self.id),
			"type": "public-key",
			"response": {
				"authenticatorData": b64(&auth),
				"clientDataJSON": b64(&client),
				"signature": b64(signature.as_bytes()),
				"userHandle": b64(&self.handle),
			},
			"clientExtensionResults": {},
		})
	}
}
