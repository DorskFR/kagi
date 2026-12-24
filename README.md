<img src="docs/assets/icon.svg" width="64" height="64" alt="">

# kagi

Passkey (WebAuthn) relying-party toolkit: a Rust crate on webauthn-rs and a browser helper.

[![CI](https://github.com/DorskFR/kagi/actions/workflows/ci.yml/badge.svg)](https://github.com/DorskFR/kagi/actions/workflows/ci.yml)
[![release](https://img.shields.io/github/v/release/DorskFR/kagi)](https://github.com/DorskFR/kagi/releases)
[![license](https://img.shields.io/github/license/DorskFR/kagi)](LICENSE)

```ts
import { readStepUp, stepUpReason } from '@dorsk/kagi';

const why = readStepUp({ code: 'step_up_required', signedInAt: 1796562000, window: 600 });
// { signedInAt: 2026-12-06T13:00:00.000Z, window: 600 }

stepUpReason(why, Date.UTC(2026, 11, 7, 12));
// "You signed in 23 h ago. This needs a sign-in within the last 10 min."
```

```mermaid
flowchart LR
  B[browser helper] <--> A[app: HTTP, sessions, users]
  A <--> K[kagi crate: ceremonies, policy] --> W[webauthn-rs]
```

Kagi runs the WebAuthn ceremonies and returns verified `(user, passkey)` results.

## Install

Both packages are consumed by git tag.

```toml
kagi = { git = "https://github.com/DorskFR/kagi", tag = "v0.7.0" }
```

```json
"@dorsk/kagi": "github:DorskFR/kagi#v0.3.1"
```

## Usage

Rust: start and finish a sign-in.

```rust
let kagi = Kagi::new(Settings::new(&url, "app", decoy_key), MemoryCeremonies::default())?;
let challenge = kagi.start_sign_in(&store, "jeanne", Some(&7), address).await?;
let signed_in = kagi.finish_sign_in(&store, &challenge.ceremony, &answer).await?;
```

Browser: get a passkey for a challenge from the server.

```ts
import { getPasskey } from '@dorsk/kagi';

const credential = await getPasskey(start.options);
```

## Documentation

[Reference](docs/reference.md): enforced rules, app contract, Rust and browser APIs.
[kagi-owner](docs/owner.md): routes, sessions and an enrolment link for an app with one person, also as a service
beside an app in another language.

## Development

```sh
make lint
make test
```

## License

MIT, see [LICENSE](LICENSE).
