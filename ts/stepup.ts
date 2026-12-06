import type { SignInChallenge } from './generated/SignInChallenge';
import type { SignInFinish } from './generated/SignInFinish';
import type { StepUpRequired } from './generated/StepUpRequired';
import { type Authenticator, getPasskey } from './index';
import type { AuthenticationResponseJSON, RequestOptionsJSON } from './json';

/** Why an action needs a fresh sign-in. `window` is in seconds. */
export type StepUp = { signedInAt: Date | null; window: number };

/** Reads a `StepUpRequired` body; anything else is `null`. */
export function readStepUp(body: unknown): StepUp | null {
	if (typeof body !== 'object' || body === null) return null;
	const b = body as Partial<StepUpRequired>;
	if (b.code !== 'step_up_required' || typeof b.window !== 'number') return null;
	const at = typeof b.signedInAt === 'number' ? new Date(b.signedInAt * 1000) : null;
	return { signedInAt: at, window: b.window };
}

/**
 * What an app wires to take part in a step-up. Every member is required except `assert` and
 * `dismissed`: a missing hook is a type error, not a state the user discovers.
 */
export interface StepUpApp {
	/** The step-up the server asked for in this action error, or `null` for any other error. */
	stepUpOf(error: unknown): StepUp | null;
	/** Starts a sign-in on the app's routes, scoped to the signed-in account. */
	startSignIn(): Promise<SignInChallenge>;
	/** Finishes it; throws when the server refuses the answer. */
	finishSignIn(finish: SignInFinish): Promise<void>;
	/**
	 * Its own step, shown before any browser dialog: says that the action needs a sign-in, when
	 * the last one was and how recent it must be, and which passkeys can do it. The answer comes
	 * from a press, which the passkey dialog then uses.
	 */
	confirmIdentity(why: StepUp): Promise<'sign-in' | 'cancel'>;
	/**
	 * The sign-in dialog was dismissed or this device holds none of the account's passkeys
	 * (browsers do not tell these apart). Offers the app's recovery route next to retrying.
	 */
	noPasskeyHere(why: StepUp): Promise<'retry' | 'cancel'>;
	/** The server refused the sign-in, or it could not be started or finished. */
	refused(error: unknown): void;
	/**
	 * Signed in again before an action that opens its own browser dialog (creating a passkey):
	 * that dialog needs a fresh press, so the person presses once more.
	 */
	resume(): Promise<'continue' | 'cancel'>;
	/** Runs the sign-in dialog; defaults to `getPasskey`. */
	assert?(options: RequestOptionsJSON): Promise<AuthenticationResponseJSON | null>;
	/** Whether an `assert` error means "dismissed or nothing here", next to the DOM ones. */
	dismissed?(error: unknown): boolean;
}

export type StepUpOutcome<T> =
	| { status: 'done'; value: T }
	| { status: 'cancelled' }
	| { status: 'refused'; error: unknown };

export type StepUpOptions = {
	/** The action opens a browser dialog itself, so `resume` runs before it is retried. */
	opensDialog?: boolean;
	/** Runs after the sign-in, before the retry: re-check what the person confirmed; throw to stop. */
	beforeRetry?: () => Promise<void>;
	/** The authenticator for the default `assert`. */
	env?: Authenticator;
};

const domDismissal = (e: unknown) =>
	e instanceof DOMException && (e.name === 'NotAllowedError' || e.name === 'AbortError');

/**
 * Runs `action`. When the server asks for a fresh sign-in, the person is told why first, signs
 * in as its own step, and the action runs once more. Errors other than a step-up are thrown.
 */
export async function stepUp<T>(
	app: StepUpApp,
	action: () => Promise<T>,
	{ opensDialog = false, beforeRetry, env }: StepUpOptions = {},
): Promise<StepUpOutcome<T>> {
	let why: StepUp | null;
	try {
		return { status: 'done', value: await action() };
	} catch (e) {
		why = app.stepUpOf(e);
		if (!why) throw e;
	}
	if ((await app.confirmIdentity(why)) === 'cancel') return { status: 'cancelled' };
	for (;;) {
		let start: SignInChallenge;
		let credential: AuthenticationResponseJSON | null;
		try {
			start = await app.startSignIn();
		} catch (error) {
			app.refused(error);
			return { status: 'refused', error };
		}
		try {
			credential = app.assert
				? await app.assert(start.options)
				: await getPasskey(start.options, {}, env);
		} catch (e) {
			if (!domDismissal(e) && !app.dismissed?.(e)) {
				app.refused(e);
				return { status: 'refused', error: e };
			}
			credential = null;
		}
		if (!credential) {
			if ((await app.noPasskeyHere(why)) === 'cancel') return { status: 'cancelled' };
			continue;
		}
		try {
			await app.finishSignIn({ ceremony: start.ceremony, credential });
		} catch (error) {
			app.refused(error);
			return { status: 'refused', error };
		}
		break;
	}
	await beforeRetry?.();
	if (opensDialog && (await app.resume()) === 'cancel') return { status: 'cancelled' };
	try {
		return { status: 'done', value: await action() };
	} catch (e) {
		if (!app.stepUpOf(e)) throw e;
		app.refused(e);
		return { status: 'refused', error: e };
	}
}

/** `seconds` in the largest whole unit: "45 s", "10 min", "23 h", "3 days". */
export function duration(seconds: number): string {
	const s = Math.max(0, Math.round(seconds));
	if (s < 60) return `${s} s`;
	if (s < 3600) return `${Math.floor(s / 60)} min`;
	if (s < 86400) return `${Math.floor(s / 3600)} h`;
	const days = Math.floor(s / 86400);
	return days === 1 ? '1 day' : `${days} days`;
}

/** "You signed in 23 h ago. This needs a sign-in within the last 10 min." */
export function stepUpReason(why: StepUp, now: number = Date.now()): string {
	const need = `This needs a sign-in within the last ${duration(why.window)}.`;
	if (!why.signedInAt) return `This session was not opened with a passkey. ${need}`;
	return `You signed in ${duration((now - why.signedInAt.getTime()) / 1000)} ago. ${need}`;
}
