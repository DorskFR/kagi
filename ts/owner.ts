import type { OwnerApp } from './generated/OwnerApp';
import type { OwnerPasskey } from './generated/OwnerPasskey';
import type { OwnerStatus } from './generated/OwnerStatus';
import type { RegistrationChallenge } from './generated/RegistrationChallenge';
import type { SignInChallenge } from './generated/SignInChallenge';
import { createPasskey, getPasskey, readStepUp, type StepUp } from './index';

export type { OwnerApp, OwnerPasskey, OwnerStatus };

/** Why something did not work. `refused` on a link: used, replaced or expired. */
export type OwnerFailure =
	| 'cancelled'
	| 'refused'
	| 'step_up'
	| 'name_taken'
	| 'already_added'
	| 'full'
	| 'too_many'
	| 'invalid'
	| 'offline'
	| 'failed';

export class OwnerError extends Error {
	constructor(
		readonly reason: OwnerFailure,
		/** With `step_up`: when the last sign-in was and how recent it must be. */
		readonly stepUp: StepUp | null = null,
	) {
		super(reason);
	}
}

/** What the client uses of the browser; tests replace it. */
export type OwnerEnvironment = {
	fetch: typeof fetch;
	create: typeof createPasskey;
	get: typeof getPasskey;
};

const KNOWN = ['refused', 'name_taken', 'already_added', 'full', 'too_many', 'invalid'] as const;

function dialogFailure(error: unknown): OwnerFailure {
	const name = error instanceof DOMException ? error.name : '';
	if (name === 'NotAllowedError' || name === 'AbortError') return 'cancelled';
	return name === 'InvalidStateError' ? 'already_added' : 'failed';
}

async function dialog<T>(open: () => Promise<T | null>): Promise<T> {
	let answer: T | null;
	try {
		answer = await open();
	} catch (error) {
		throw new OwnerError(dialogFailure(error));
	}
	if (answer === null) throw new OwnerError('cancelled');
	return answer;
}

/** The browser side of the `kagi-owner` routes. Every call but `status` throws `OwnerError`. */
export function ownerClient(environment: Partial<OwnerEnvironment> = {}) {
	const env: OwnerEnvironment = {
		fetch: (input, init) => fetch(input, init),
		create: createPasskey,
		get: getPasskey,
		...environment,
	};

	async function post(path: string, body: unknown = {}): Promise<Response> {
		let response: Response;
		try {
			response = await env.fetch(`/auth/passkey${path}`, {
				method: 'POST',
				credentials: 'same-origin',
				headers: { 'content-type': 'application/json' },
				body: JSON.stringify(body),
			});
		} catch {
			throw new OwnerError('offline');
		}
		if (response.ok) return response;
		const answer: unknown = await response.json().catch(() => null);
		const stepUp = readStepUp(answer);
		if (stepUp) throw new OwnerError('step_up', stepUp);
		const code = (answer as { error?: unknown } | null)?.error;
		throw new OwnerError(KNOWN.find((known) => known === code) ?? 'failed');
	}

	async function create(path: string, grant: object, name: string): Promise<void> {
		const started = await post(`${path}/start`, { ...grant, name });
		const { ceremony, options } = (await started.json()) as RegistrationChallenge;
		const credential = await dialog(() => env.create(options));
		await post(`${path}/finish`, { ...grant, ceremony, credential });
	}

	return {
		/** `null` while passkeys are off or the server cannot be reached. */
		async status(): Promise<OwnerStatus | null> {
			try {
				const response = await env.fetch('/auth/passkey', { credentials: 'same-origin' });
				return response.ok ? ((await response.json()) as OwnerStatus) : null;
			} catch {
				return null;
			}
		},
		async signIn(): Promise<void> {
			const started = await post('/login/start');
			const { ceremony, options } = (await started.json()) as SignInChallenge;
			const credential = await dialog(() => env.get(options));
			await post('/login/finish', { ceremony, credential });
		},
		signOut: () => post('/logout').then(() => {}),
		/** Ends every session and every app's login, this one included. */
		signOutEverywhere: () => post('/logout/everywhere').then(() => {}),
		add: (name: string) => create('/add', {}, name),
		remove: (id: number) => post('/remove', { id }).then(() => {}),
		/** Hands an app beside the site its sign-in: the address to open, good once and for a minute. */
		async startApp(challenge: string, name: string): Promise<string> {
			const response = await post('/app/start', { challenge, name });
			return ((await response.json()) as { address: string }).address;
		},
		removeApp: (id: number) => post('/app/remove', { id }).then(() => {}),
		/** Throws `refused` when the link no longer works. */
		checkLink: (token: string) => post('/link', { token }).then(() => {}),
		/** Adds a passkey with a link. It signs nobody in: call `signIn` after a fresh press. */
		enrol: (token: string, name: string) => create('/link', { token }, name),
	};
}

export type OwnerClient = ReturnType<typeof ownerClient>;

/**
 * Takes the link's token out of the address, so it does not stay on screen or in the tab's history.
 * Empty when the page was opened without one. A second link opened in the same tab changes only
 * the fragment and loads nothing: reload on `hashchange`.
 */
export function takeLinkToken(
	location: Pick<Location, 'pathname' | 'hash'> = window.location,
	history: Pick<History, 'replaceState' | 'state'> = window.history,
): string {
	const token = location.hash.slice(1);
	history.replaceState(history.state, '', location.pathname);
	return token;
}
