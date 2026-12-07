import { fromBase64url, toBase64url } from './base64url';
import type {
	AuthenticationResponseJSON,
	CreationOptionsJSON,
	CreationPublicKeyJSON,
	CredentialDescriptorJSON,
	RegistrationResponseJSON,
	RequestOptionsJSON,
	RequestPublicKeyJSON,
} from './json';

export { fromBase64url, toBase64url } from './base64url';
export type { RegistrationChallenge } from './generated/RegistrationChallenge';
export type { RegistrationFinish } from './generated/RegistrationFinish';
export type { SignInChallenge } from './generated/SignInChallenge';
export type { SignInFinish } from './generated/SignInFinish';
export type { StepUpRequired } from './generated/StepUpRequired';
export type * from './json';
export {
	duration,
	readStepUp,
	type StepUp,
	type StepUpApp,
	type StepUpOptions,
	type StepUpOutcome,
	stepUp,
	stepUpReason,
} from './stepup';

export type Parsers = {
	parseCreationOptionsFromJSON?: (
		json: PublicKeyCredentialCreationOptionsJSON,
	) => PublicKeyCredentialCreationOptions;
	parseRequestOptionsFromJSON?: (
		json: PublicKeyCredentialRequestOptionsJSON,
	) => PublicKeyCredentialRequestOptions;
	isConditionalMediationAvailable?: () => Promise<boolean>;
};

/** What the helpers run against: the browser by default, a stub in tests. */
export type Authenticator = {
	parsers?: Parsers;
	credentials?: Pick<CredentialsContainer, 'create' | 'get'>;
};

const descriptor = (d: CredentialDescriptorJSON): PublicKeyCredentialDescriptor => ({
	type: d.type,
	id: fromBase64url(d.id),
	...(d.transports ? { transports: d.transports as AuthenticatorTransport[] } : {}),
});

export function creationOptions(
	json: CreationPublicKeyJSON,
	parsers: Parsers = {},
): PublicKeyCredentialCreationOptions {
	if (parsers.parseCreationOptionsFromJSON) {
		return parsers.parseCreationOptionsFromJSON(
			json as unknown as PublicKeyCredentialCreationOptionsJSON,
		);
	}
	return {
		...json,
		attestation: json.attestation as AttestationConveyancePreference | undefined,
		authenticatorSelection: json.authenticatorSelection as AuthenticatorSelectionCriteria,
		extensions: json.extensions as AuthenticationExtensionsClientInputs | undefined,
		challenge: fromBase64url(json.challenge),
		user: { ...json.user, id: fromBase64url(json.user.id) },
		excludeCredentials: json.excludeCredentials?.map(descriptor),
	};
}

export function requestOptions(
	json: RequestPublicKeyJSON,
	parsers: Parsers = {},
): PublicKeyCredentialRequestOptions {
	if (parsers.parseRequestOptionsFromJSON) {
		return parsers.parseRequestOptionsFromJSON(
			json as unknown as PublicKeyCredentialRequestOptionsJSON,
		);
	}
	return {
		...json,
		userVerification: json.userVerification as UserVerificationRequirement | undefined,
		extensions: json.extensions as AuthenticationExtensionsClientInputs | undefined,
		challenge: fromBase64url(json.challenge),
		allowCredentials: json.allowCredentials?.map(descriptor),
	};
}

type AnyResponse = AuthenticatorResponse &
	Partial<AuthenticatorAttestationResponse> &
	Partial<AuthenticatorAssertionResponse>;

/** The JSON webauthn-rs reads: the browser's `toJSON()`, or the same built by hand. */
export function credentialJSON(
	credential: PublicKeyCredential,
): RegistrationResponseJSON | AuthenticationResponseJSON {
	if (typeof credential.toJSON === 'function') {
		return credential.toJSON() as RegistrationResponseJSON | AuthenticationResponseJSON;
	}
	const r = credential.response as AnyResponse;
	const response: Record<string, unknown> = { clientDataJSON: toBase64url(r.clientDataJSON) };
	if (r.attestationObject) {
		response.attestationObject = toBase64url(r.attestationObject);
		if (typeof r.getTransports === 'function') response.transports = r.getTransports();
	}
	if (r.authenticatorData) response.authenticatorData = toBase64url(r.authenticatorData);
	if (r.signature) response.signature = toBase64url(r.signature);
	if (r.userHandle !== undefined) {
		response.userHandle = r.userHandle ? toBase64url(r.userHandle) : null;
	}
	return {
		id: credential.id,
		rawId: toBase64url(credential.rawId),
		type: credential.type,
		authenticatorAttachment: credential.authenticatorAttachment ?? null,
		response,
		clientExtensionResults: credential.getClientExtensionResults() as Record<string, unknown>,
	} as RegistrationResponseJSON | AuthenticationResponseJSON;
}

function browser(): Authenticator {
	if (typeof PublicKeyCredential === 'undefined' || typeof navigator === 'undefined') return {};
	return {
		parsers: PublicKeyCredential as unknown as Parsers,
		credentials: navigator.credentials,
	};
}

export function passkeysSupported(env: Authenticator = browser()): boolean {
	return env.credentials !== undefined;
}

/** Whether the browser offers passkeys in the name field's autofill. */
export async function autofillSupported(env: Authenticator = browser()): Promise<boolean> {
	const available = env.parsers?.isConditionalMediationAvailable;
	if (!env.credentials || typeof available !== 'function') return false;
	try {
		return await available.call(env.parsers);
	} catch {
		return false;
	}
}

function need(env: Authenticator): Pick<CredentialsContainer, 'create' | 'get'> {
	if (!env.credentials) throw new Error('This browser cannot use passkeys.');
	return env.credentials;
}

export type CeremonyOptions = { signal?: AbortSignal };

type Open = { controller: AbortController; settled: Promise<boolean> };
type Slots = { autofill?: Open; modal?: Open };

const slots = new WeakMap<object, Slots>();
const SETTLE_MS = 1000;
const YIELDED = Symbol('yielded');

function slotsOf(credentials: object): Slots {
	let open = slots.get(credentials);
	if (!open) {
		open = {};
		slots.set(credentials, open);
	}
	return open;
}

function linked(signal?: AbortSignal): AbortController {
	const controller = new AbortController();
	if (signal?.aborted) controller.abort(signal.reason);
	else signal?.addEventListener('abort', () => controller.abort(signal.reason), { once: true });
	return controller;
}

function settledWithin<T>(
	settled: Promise<T>,
	ms: number | null,
	signal?: AbortSignal,
): Promise<T | undefined> {
	return new Promise((resolve) => {
		const done = (value?: T) => {
			if (timer !== undefined) clearTimeout(timer);
			signal?.removeEventListener('abort', stop);
			resolve(value);
		};
		const stop = () => done();
		const timer = ms === null ? undefined : setTimeout(stop, ms);
		if (signal?.aborted) return done();
		signal?.addEventListener('abort', stop, { once: true });
		settled.then(done, stop);
	});
}

/**
 * Browsers lose a prompt opened while another request is still being torn down, so the
 * requests on one credentials container take turns: a modal aborts the autofill request
 * and waits for it to settle; autofill waits for a modal and gives way when it succeeds.
 */
async function oneAtATime<T>(
	credentials: object,
	autofill: boolean,
	signal: AbortSignal | undefined,
	request: (signal: AbortSignal) => Promise<T>,
): Promise<T | typeof YIELDED> {
	const open = slotsOf(credentials);
	const controller = linked(signal);
	let settle: (ok: boolean) => void = () => {};
	const mine: Open = { controller, settled: new Promise((resolve) => (settle = resolve)) };
	const replaced = open.autofill;
	if (autofill) open.autofill = mine;
	else open.modal = mine;
	let ok = false;
	try {
		if (replaced) {
			replaced.controller.abort();
			await settledWithin(replaced.settled, SETTLE_MS);
		}
		if (autofill) {
			while (open.modal && !controller.signal.aborted) {
				if (await settledWithin(open.modal.settled, null, controller.signal)) return YIELDED;
			}
			if (controller.signal.aborted) return YIELDED;
		}
		const answer = await request(controller.signal);
		ok = answer !== null;
		return answer;
	} catch (e) {
		if (autofill && controller.signal.aborted) return YIELDED;
		throw e;
	} finally {
		settle(ok);
		if (open.autofill === mine) delete open.autofill;
		if (open.modal === mine) delete open.modal;
	}
}

/**
 * Runs the registration ceremony; the answer is the `credential` of `RegistrationFinish`.
 * An open autofill request is withdrawn first.
 */
export async function createPasskey(
	options: CreationOptionsJSON,
	{ signal }: CeremonyOptions = {},
	env: Authenticator = browser(),
): Promise<RegistrationResponseJSON> {
	const credentials = need(env);
	const publicKey = creationOptions(options.publicKey, env.parsers);
	const credential = await oneAtATime(credentials, false, signal, (own) =>
		credentials.create({ publicKey, signal: own }),
	);
	if (!credential || credential === YIELDED) throw new Error('No passkey was created.');
	return credentialJSON(credential as PublicKeyCredential) as RegistrationResponseJSON;
}

/**
 * Runs a sign-in; the answer is the `credential` of `SignInFinish`. A modal sign-in
 * withdraws an open autofill request first. With conditional options it waits for the user
 * to pick a passkey from autofill and answers `null` once `signal` aborts it, a newer
 * autofill request replaces it, or a modal ceremony takes over.
 */
export async function getPasskey(
	options: RequestOptionsJSON,
	{ signal }: CeremonyOptions = {},
	env: Authenticator = browser(),
): Promise<AuthenticationResponseJSON | null> {
	const credentials = need(env);
	const publicKey = requestOptions(options.publicKey, env.parsers);
	const credential = await oneAtATime(
		credentials,
		options.mediation === 'conditional',
		signal,
		(own) =>
			credentials.get({
				publicKey,
				...(options.mediation ? { mediation: options.mediation } : {}),
				signal: own,
			}),
	);
	if (credential === YIELDED) return null;
	if (!credential) throw new Error('No passkey was chosen.');
	return credentialJSON(credential as PublicKeyCredential) as AuthenticationResponseJSON;
}

/**
 * Offers passkeys in the name field's autofill (`autocomplete="username webauthn"`) until
 * the returned function stops it. `start` fetches the autofill challenge, `finish` sends
 * the picked passkey, `failed` hears any error before a stop. A modal sign-in or
 * registration takes over on its own; call again to offer autofill after one failed.
 */
export function startAutofill<C extends { options: RequestOptionsJSON }>(
	start: () => Promise<C>,
	finish: (challenge: C, credential: AuthenticationResponseJSON) => Promise<void>,
	failed: (e: unknown) => void,
	env: Authenticator = browser(),
): () => void {
	const controller = new AbortController();
	(async () => {
		if (!(await autofillSupported(env))) return;
		const challenge = await start();
		if (controller.signal.aborted) return;
		const credential = await getPasskey(
			{ ...challenge.options, mediation: 'conditional' },
			{ signal: controller.signal },
			env,
		);
		if (credential && !controller.signal.aborted) await finish(challenge, credential);
	})().catch((e) => {
		if (!controller.signal.aborted) failed(e);
	});
	return () => controller.abort();
}

export function passkeyError(e: unknown, fallback: string): string {
	if (e instanceof DOMException) {
		if (e.name === 'NotAllowedError') return 'The passkey request was cancelled or timed out.';
		if (e.name === 'InvalidStateError') return 'This device already holds a passkey for you.';
		if (e.name === 'SecurityError') return 'Passkeys do not work at this address.';
		if (e.name === 'AbortError') return 'The passkey request was cancelled.';
	}
	return e instanceof Error && e.message ? e.message : fallback;
}
