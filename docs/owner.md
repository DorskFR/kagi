# kagi-owner reference

Passkey sign-in for an app that belongs to one person: axum routes, cookie sessions and a one-time
link, on top of `kagi`. There are no users, names or roles, and no route that creates any. An app
with several users uses `kagi` directly.

```toml
kagi-owner = { git = "https://github.com/DorskFR/kagi", tag = "v0.8.0" }
```

```rust
use kagi_owner::{FileStore, Owner, kagi::Url};

fn passkeys(url: Option<&Url>) -> Result<axum::Router, Box<dyn std::error::Error>> {
	Ok(match url {
		Some(url) => Owner::new("app", url, FileStore::new("/data/passkeys.json"))?.router(),
		None => kagi_owner::off(),
	})
}
```

Merge the router inside the app's own access rules. When `Owner::new` or the store fails, log it
and use `off()`: the app must start without passkeys.

## Rules it enforces

- The first passkey needs a link from `Command::Link`, run on the server: good once, 24 hours, one
  at a time. It is used up in the change that stores the passkey. Every new passkey ends an open
  link. A link opens no session.
- Adding and removing need a session whose person signed in with a passkey within the
  last ten minutes (`step_up_required` otherwise). Whatever let the request past the app's proxy,
  such as a client certificate, is no sign-in.
- The last passkey can be removed: the command line always makes a new link.
- Sessions live 30 days and are extended while in use, up to 180 days after the sign-in. Removing a passkey ends the sessions it
  opened. The cookie is `__Host-<app>_session`: `HttpOnly`, `Secure`, `SameSite=Strict`.
- Every POST must carry the `Origin` of the app's own address and a JSON body.
- 20 refused attempts from one address block it for 15 minutes. The address is the last
  `x-forwarded-for` entry, so the app must sit behind a proxy that appends it.
- Tokens are stored as SHA-256 and never logged. The reason for a refusal goes to the log only.

The routes decide nothing about the rest of the app, and there is no guard for other routes yet:
the crate is meant for apps that something else, such as a client certificate, already closes.
Without that, anybody could fill the ceremony store from many networks and keep the person from
signing in.

## Store

`Store` keeps one small document. `FileStore` writes a file of mode 0600 with a lock file next to
it, for one host. Run the app's commands as the app's user: another one is refused. In Postgres, one row does: `select … for update`, change, `update`, commit,
with a lock timeout and connections of its own.

A document that no longer parses turns passkeys off and is never overwritten. The way back is to
delete it and make a new link.

## Command line

`Command::{Link, EndLink, List, Remove}` run against the same store as the app. The text of `Link`
is a secret: print it to the person's own terminal and log it nowhere.

## Browser

```ts
import { ownerClient, takeLinkToken } from '@dorsk/kagi/owner';

const owner = ownerClient();
const status = await owner.status(); // null while passkeys are off
await owner.signIn();
```

The app serves a page at `/enrol` for the link: `takeLinkToken`, `checkLink`, `enrol`, then a button
that calls `signIn`, so the new passkey has proven itself before the page is left.

## Beside an app in another language

`ghcr.io/dorskfr/kagi-service` runs these routes as a program. Send `/auth/passkey` of the app's
address to it, and everything else to the app.

| Setting | |
| --- | --- |
| `KAGI_APP` | name of the app: lowercase letters, digits and dashes |
| `KAGI_URL` | where the app is opened |
| `KAGI_STATE` | the state file; its folder must be writable for uid 65532 |
| `KAGI_LISTEN` | `0.0.0.0:8099` by default |

`kagi-service link`, `link --end`, `list` and `remove ID` are the commands above. With a wrong
setting it logs the reason and answers 404.

The app can ask who is there: `GET /auth/passkey` with the request's `Cookie` header, sent to the
service directly, answers `signedIn: true` for a session. Send only that header, trust no other
answer, and treat an error as nobody.
