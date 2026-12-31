# kagi reference

A shared passkey (WebAuthn) relying-party toolkit: a framework-agnostic Rust crate on
[webauthn-rs](https://github.com/kanidm/webauthn-rs) 0.6.2 and a zero-dependency browser helper.
Both ship from this repo and are consumed by git tag:

```toml
kagi = { git = "https://github.com/DorskFR/kagi", tag = "v0.6.0" }
```

```json
"@dorsk/kagi": "github:DorskFR/kagi#v0.3.0"
```

kagi does the WebAuthn ceremonies and the rules around them. It returns verified
`(user, passkey)` results; everything that touches HTTP or sessions stays in the app.

## Rules kagi enforces

- **Relying party from one public URL.** The URL is the only origin and its host the RP id, or
  `Settings::rp_id` when that names a parent domain of the host. Android apps are the one
  addition: they sign with `android:apk-key-hash:<hash>`, accepted only for the certificates in
  `Settings::android_apps` (none by default), compared exactly. Paths, queries, fragments,
  credentials, IP literals and plain http outside `localhost` are refused.
- **Ceremonies** (`CeremonyStore`, in-memory `MemoryCeremonies`):
  - ids are 32 random bytes and only their SHA-256 is stored;
  - each has a purpose (register, sign-in, enrol by grant), is single-use (taken even when the
    finish then fails or names the wrong purpose) and lives 5 minutes;
  - one client address (IPv6 grouped by /64) holds at most 20; more is refused with a retry delay
    and never evicts anyone else's ceremony;
  - 10,000 in total; more is refused (`Error::Busy`), nothing is evicted.
  - with the `serde` feature a `Ceremony` serializes, so apps running several replicas can keep
    ceremonies in a shared store (Postgres, Redis). Such a store follows the same contract: ids
    from `ceremony_id`, only `ceremony_key(id)` kept, `take` removes the row even when it has
    expired, and the limits above (`Limits`, addresses grouped by `network`). The serialized
    form holds the webauthn-rs challenge state: it stays server side.
- **Sign-in:** username-first, usernameless (discoverable) and conditional-UI autofill. After every
  sign-in the counter and backup flags are written back through `CredentialStore::update`. A
  signature counter that does not move forward refuses the sign-in with `Error::Cloned`, apart
  from `Error::Rejected`, so the app can log it as a possibly cloned key.
- **Decoys:** an unknown name and a name without passkeys get the same answer as each other,
  shaped exactly like a real one (same webauthn-rs serializer). Credential ids come from
  webauthn-rs's fake distribution keyed by an app-supplied HMAC key, so they are stable for a name
  across restarts as long as the key is persisted. Transports follow the authenticator the id
  length stands for, as webauthn-rs would have stored them (security keys `["nfc","usb"]`, synced
  and platform passkeys none).
- **Adding a passkey needs a `Proof`:**
  - `Proof::RecentSignIn { at, human }`: `at` is the time of the session's last sign-in
    *assertion* (password or passkey), not when the session was created or rotated, and `human`
    says a person made it. The window defaults to 10 minutes (`Settings::step_up`). Registering a
    passkey returns no new `at`, so it can never extend the window.
  - `Proof::Grant { grant }`: an invite or reset token the app has already verified. This enrols
    identifier + passkey with no password; the grant reference comes back from
    `finish_enrolment`.
  - Too old a sign-in is `Error::StepUp(StepUp { signed_in_at, window })`. Actions the app guards
    itself (renaming or removing a passkey, ending sessions) use `Kagi::recent_sign_in`, so every
    change judges the same window and answers the same details.
  - The ceremony is bound to a `binding` string (session id, grant) checked again at the finish.
  - `start_registration_with` keeps a small app value server side with the ceremony, such as the
    label chosen at the start, and hands it back as `Registered::data` / `Enrolment::data`.
    `finish_carried_registration` labels the passkey with it, so the finish request cannot rename
    it.
- **Account model** (`PasskeyRole`):
  - `Only`: the account has no password; passkeys are the only way in.
  - `Alternative`: passkeys sit next to the password, which keeps working.
  - `ReplacesPassword`: the first passkey turns password sign-in off for good
    (`role.password_sign_in(count)`); `Registered::first` tells the app when that happens.
  - Last-credential guard: the last passkey can only be removed under `Alternative` while the
    account still has a password. `CredentialStore::remove` gets `keep_last` and must check and
    delete atomically.
  - `remove` returns the removed passkey id so the app can end the sessions it opened.
- Stored credentials are webauthn-rs `Passkey` values in its serde format, so existing rows keep
  working.

## What stays in the app

Sessions and cookies, CSRF and `Origin` checks, user tables, HTTP routes, resolving a typed name to
a user, rate limiting (count every `Error::Rejected { name, .. }` and `Error::Cloned { name }`: they
carry the name the sign-in was started for), keeping `SignedIn::at` on the session it opens, ending
sessions when a passkey is removed or when the first passkey replaces the password, storing an
`Enrolment` and consuming its grant in one transaction, and passkey labels and listing.

## App contract

An app that uses kagi takes on the duties below. The left column is what the person can run into,
the right one what answers it: a kagi type the compiler holds the app to, or a rule only review
holds it to. `@dorsk/kagi/contract` checks the browser wiring.

### Server

| State | The app |
| --- | --- |
| `Error::StepUp(step_up)` from a kagi call or from `recent_sign_in` | answers `StepUpRequired::from(step_up)` (code `step_up_required`, last sign-in, window) in the error body, with a status of its choice |
| Any action that changes passkeys or sessions | calls `recent_sign_in(session's last human sign-in)` first; never its own window |
| A sign-in that opens a session | keeps `SignedIn::at` on it; registering a passkey never refreshes it |
| `Error::Rejected` / `Error::Cloned` | counts it against `name` for rate limiting, and logs `reason` (`Refusal`); never sends `reason` to the browser |
| A passkey removed, or the first one replacing the password | ends the sessions it opened |

### Browser: `StepUpApp`

Every guarded action runs through `stepUp(app, action, { opensDialog })`. Each hook is required
(`assert` and `dismissed` excepted), so a state cannot be left unhandled:

| Hook | When | Must |
| --- | --- | --- |
| `stepUpOf(error)` | an action failed | return `readStepUp(body)` for the app's step-up answer, `null` otherwise |
| `startSignIn` / `finishSignIn` | the person agreed to sign in | call the app's sign-in routes for the signed-in account |
| `confirmIdentity(why)` | before any browser dialog | show its own "Confirm it's you" step: that a sign-in is needed, when the last one was and how recent it must be (`stepUpReason`), and which of the account's passkeys can do it. Resolve on a press: the passkey dialog uses it |
| `noPasskeyHere(why)` | the sign-in dialog was dismissed or nothing here holds a passkey (browsers do not tell these apart) | offer retrying and the app's recovery route (enrolment code, signing in from another device) |
| `refused(error)` | the server refused the sign-in, or it could not start | say so; the action is not retried |
| `resume()` | signed in again, before an action that opens its own dialog (`opensDialog`, e.g. creating a passkey) | ask for one more press: the sign-in used up the last one |
| `assert` / `dismissed` | optional | run the app's own dialog wrapper, and say which of its errors mean "dismissed" |

Rules no type can hold:

- Never chain a sign-in into another ceremony out of sight. A passkey prompt the person did not
  ask for reads as the wrong ceremony ("No passkeys found" in the middle of a registration).
- `beforeRetry` re-checks what the person confirmed (the consequence of a removal) after the sign-in
  and throws to stop when it changed.
- Words come from the app; `stepUpReason` and `duration` are there to reuse.

### Browser: passkey requests

- Every passkey request goes through kagi (`getPasskey`, `createPasskey`, `startAutofill`), never
  `navigator.credentials` directly: kagi keeps one request at a time.
- Autofill runs through `startAutofill`, stopped when the page leaves. Offer it again after a
  failed button sign-in, never after one that succeeded.

### Contract tests

```ts
import { stepUpContract, type ContractSubject } from '@dorsk/kagi/contract';

const subject = (): ContractSubject => ({
	app: (user, env) => ({ ...myStepUpApp(env), ...user }),
	guarded: () => renamePasskey('id', 'name'), // against a stub server that wants a step-up
	refuseNextSignIn: () => stubServer.refuseNextSignIn(),
});

for (const c of stepUpContract) test(c.name, () => c.run(subject()));
```

The cases run `stepUp` on the app's own `stepUpOf`, sign-in routes and dialog wrapper, against a
scripted person and authenticator: the step-up comes before any dialog, declining opens nothing,
a dismissed dialog leads to recovery, a refused sign-in is not retried, and a dialog-opening action
waits for another press.

## Rust

```rust,no_run
use std::net::IpAddr;
use std::time::SystemTime;

use kagi::{
	Account, CredentialStore, Error, Kagi, MemoryCeremonies, PasskeyRole, Proof,
	PublicKeyCredential, RegisterPublicKeyCredential, Settings, Url,
};

fn relying_party(decoy_key: &[u8]) -> Result<Kagi<u64>, Error> {
	let url = Url::parse("https://app.example").expect("a URL");
	Kagi::new(Settings::new(&url, "app", decoy_key), MemoryCeremonies::default())
}

async fn flows<C: CredentialStore<User = u64>>(
	kagi: &Kagi<u64>,
	store: &C,
	address: Option<IpAddr>,
	answer: &PublicKeyCredential,
	created: &RegisterPublicKeyCredential,
	last_sign_in: SystemTime,
) -> Result<(), Error> {
	// Username-first: the app resolves the name; unknown names get a decoy.
	let challenge = kagi.start_sign_in(store, "jeanne", Some(&7), address).await?;
	let signed_in = kagi.finish_sign_in(store, &challenge.ceremony, answer).await?;
	let _ = (signed_in.user, signed_in.passkey, signed_in.at);

	// Autofill on the name field, finished by the same `finish_sign_in`.
	let _autofill = kagi.start_discoverable(address, true).await?;

	// Adding a passkey from a session whose last assertion was at `last_sign_in`.
	let account = Account { user: 7, name: "jeanne", display_name: "Jeanne" };
	let proof = Proof::RecentSignIn { at: last_sign_in, human: true };
	let started = kagi.start_registration(store, account, proof, "session-id", address).await?;
	let registered =
		kagi.finish_registration(store, &started.ceremony, "session-id", created, "Phone").await?;

	// Removing it, then ending the sessions it opened.
	let removed =
		kagi.remove(store, &7, &registered.passkey, PasskeyRole::Alternative, true).await?;
	let _ = removed.passkey;
	Ok(())
}
```

`CredentialStore` is the app's passkey table: `user_handle` (keep the derivation existing passkeys
were registered with, or use `derived_handle`), `passkeys`, `find`, `add`, `update`, `remove`.
Its methods are plain `async fn`s; the futures kagi returns are `Send`.

### Android apps

One setting names the apps, for both halves of what Android wants:

```rust
use kagi::{Settings, Url, asset_links, parse_android_apps};

fn passkeys_for(setting: &str, url: &Url, key: &[u8]) -> Result<(), String> {
	let apps = parse_android_apps(setting)?; // package=fingerprint, comma-separated
	let certificates: Vec<_> = apps.iter().map(|app| *app.certificate()).collect();
	let settings = Settings { android_apps: &certificates, ..Settings::new(url, "app", key) };
	let body = asset_links(&apps); // GET /.well-known/assetlinks.json, without a login
	Ok(())
}
```

`apksigner verify --print-certs app.apk` prints the fingerprint. Answer 404 when the setting names no app. The body also lets a named app open the site's links.

kagi checks the certificate only, because that is all Android puts in the origin: every app signed with a listed key passes. The package name counts for Android alone. Apps that must be kept apart need a key each.

### An app beside the site

An app that can't use the site's passkeys itself sends the person to the browser. `AppCodes` hands it the sign-in: PKCE, S256
only, a code good once and for a minute. The page and the routes are the app's; `kagi-owner` has them for one person.

```rust
use kagi::{AppCodes, Error};

fn hand_over(codes: &AppCodes<i64>, challenge: &str, verifier: &str) -> Result<Option<i64>, Error> {
	let code = codes.start(challenge, 7)?; // in the browser, signed in: goes into the address that opens the app
	Ok(codes.finish(&code, verifier)) // from the app: its account, or nothing
}
```

### An app with accounts, in another language

`kagi-service verify` (image `ghcr.io/dorskfr/kagi-service`, settings `KAGI_APP` and `KAGI_URL`) runs the ceremonies for it.
It stores nothing but open ceremonies: the app keeps each `passkey` as it comes, with its user and its `credentialId`, which
must be unique. Bodies are JSON, all `POST`:

| Path | The app sends | It gets |
| --- | --- | --- |
| `/verify/add/start` | `user`, `name`, `displayName`, `binding`, `data`, `address`, `passkeys`: all the user has | `ceremony`, `options` |
| `/verify/add/finish` | `ceremony`, `binding`, `credential` | `user`, `data`, `credentialId`, `passkey` |
| `/verify/sign-in/start` | `address` | `ceremony`, `options` |
| `/verify/sign-in/finish` | `ceremony`, `credential`, `held`: `{ user, passkey }` stored under `credential.id`, or `null` | `user`, and `passkey` when the stored one changed |

- The app checks the person before `add/start`, by the password or a recent sign-in. `binding` ties the finish to the same
  session; `user` at the finish is who started it. `data` is carried along, such as the passkey's name.
- `KAGI_APP` (lowercase letters, digits and dashes) never changes: it is part of every passkey, and under another name none
  signs in.
- The passkey itself names its user: a sign-in with a passkey stored under another user is refused.
- Refusals are `401 refused`, too many ceremonies of one `address` `429 too_many`, with the reason in the log only.
- It takes whoever reaches it for the app, so it listens on `127.0.0.1` unless `KAGI_LISTEN` says otherwise. Sessions,
  same-origin checks and counting refused attempts stay in the app.

## Browser

```ts
import { getPasskey, type SignInChallenge, startAutofill } from '@dorsk/kagi';

const start: SignInChallenge = await (await fetch('/auth/passkey/start', { method: 'POST' })).json();
const credential = await getPasskey(start.options);
await fetch('/auth/passkey/finish', {
	method: 'POST',
	body: JSON.stringify({ ceremony: start.ceremony, credential }),
});

// Autofill: needs `autocomplete="username webauthn"` on the name input.
const stopAutofill = startAutofill(
	async (): Promise<SignInChallenge> =>
		(await fetch('/auth/passkey/autofill', { method: 'POST' })).json(),
	(challenge, credential) => finishSignIn(challenge.ceremony, credential),
	(e) => showError(e),
);
// Call `stopAutofill()` when the page leaves. A button sign-in needs no stop.
```

The helpers use the browser's `PublicKeyCredential.parse*FromJSON` and `toJSON` when present and
fall back to their own base64url code. `ts/generated` holds the wire types (`RegistrationChallenge`,
`SignInChallenge`, `RegistrationFinish`, `SignInFinish`, `StepUpRequired`) generated from the Rust
side by ts-rs. Guarded actions go through `stepUp` (see the App contract).

Passkey requests take turns on one page. `getPasskey` and `createPasskey` withdraw an open
autofill request and wait for it to settle, at most a second, before the prompt opens: a prompt
opened while the browser still tears down the autofill request can be lost (Firefox on Android),
leaving the button spinning. An autofill request waits for an open prompt and gives way when it
succeeds.

## Development

`make lint` and `make test` (the latter also regenerates `ts/generated`).
