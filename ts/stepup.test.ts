import { describe, expect, it } from 'vitest';
import { type ContractSubject, type ContractUser, stepUpContract } from './contract';
import {
	type Authenticator,
	duration,
	getPasskey,
	readStepUp,
	type StepUp,
	type StepUpApp,
	stepUp,
	stepUpReason,
} from './index';

class HttpError extends Error {
	constructor(
		readonly status: number,
		readonly body: unknown,
	) {
		super(`HTTP ${status}`);
	}
}

const STEP_UP_BODY = { code: 'step_up_required', signedInAt: 1_765_000_000, window: 600 };

/** A reference app: an in-memory server behind its own transport, as a real app wires it. */
function referenceApp(): ContractSubject & { signIns: number } {
	let signedIn = false;
	let refuseNext = false;
	const subject = {
		signIns: 0,
		app: (user: ContractUser, env: Authenticator): StepUpApp => ({
			...user,
			stepUpOf: (e) => (e instanceof HttpError && e.status === 403 ? readStepUp(e.body) : null),
			startSignIn: async () => ({
				ceremony: 'c1',
				options: { publicKey: { challenge: 'AAAA', allowCredentials: [] } },
			}),
			finishSignIn: async (finish) => {
				if (finish.ceremony !== 'c1' || !finish.credential.id) throw new HttpError(400, {});
				if (refuseNext) {
					refuseNext = false;
					throw new HttpError(401, { error: 'not accepted' });
				}
				subject.signIns += 1;
				signedIn = true;
			},
			assert: (options) => getPasskey(options, {}, env),
		}),
		guarded: async () => {
			if (!signedIn) throw new HttpError(403, STEP_UP_BODY);
			return 'renamed';
		},
		refuseNextSignIn: () => {
			refuseNext = true;
		},
	};
	return subject;
}

describe('the step-up contract on a reference app', () => {
	for (const c of stepUpContract) it(c.name, () => c.run(referenceApp()));
});

const why: StepUp = { signedInAt: new Date(1_765_000_000_000), window: 600 };

function app(over: Partial<StepUpApp> = {}): StepUpApp & { calls: string[] } {
	const calls: string[] = [];
	return {
		calls,
		stepUpOf: (e) => (e === 'step-up' ? why : null),
		startSignIn: async () => ({ ceremony: 'c', options: { publicKey: { challenge: 'AAAA' } } }),
		finishSignIn: async () => {
			calls.push('finish');
		},
		confirmIdentity: async () => 'sign-in',
		noPasskeyHere: async () => 'cancel',
		refused: (e) => {
			calls.push(`refused:${String(e)}`);
		},
		resume: async () => 'continue',
		assert: async () => {
			calls.push('assert');
			return { id: 'x' } as never;
		},
		...over,
	};
}

describe('stepUp', () => {
	it('answers at once when no step-up is needed and opens nothing', async () => {
		const a = app();
		expect(await stepUp(a, async () => 1)).toEqual({ status: 'done', value: 1 });
		expect(a.calls).toEqual([]);
	});

	it('throws errors that are not a step-up, untouched', async () => {
		const boom = new Error('boom');
		await expect(
			stepUp(app(), async () => {
				throw boom;
			}),
		).rejects.toBe(boom);
	});

	it('reports a second step-up after signing in instead of looping', async () => {
		const a = app();
		const outcome = await stepUp(a, async () => {
			throw 'step-up';
		});
		expect(outcome).toEqual({ status: 'refused', error: 'step-up' });
		expect(a.calls).toEqual(['assert', 'finish', 'refused:step-up']);
	});

	it('hands the reason to confirmIdentity and noPasskeyHere', async () => {
		const seen: StepUp[] = [];
		const a = app({
			confirmIdentity: async (w) => {
				seen.push(w);
				return 'sign-in';
			},
			noPasskeyHere: async (w) => {
				seen.push(w);
				return 'cancel';
			},
			assert: async () => null,
		});
		await stepUp(a, async () => {
			throw 'step-up';
		});
		expect(seen).toEqual([why, why]);
	});

	it('treats app-declared dismissals as no passkey and other dialog errors as refused', async () => {
		class Gone extends Error {}
		const dismissed = app({
			assert: async () => {
				throw new Gone();
			},
			dismissed: (e) => e instanceof Gone,
		});
		const fail = async () => {
			throw 'step-up';
		};
		expect(await stepUp(dismissed, fail)).toEqual({ status: 'cancelled' });
		const broken = app({
			assert: async () => {
				throw new Error('SecurityError');
			},
		});
		expect((await stepUp(broken, fail)).status).toBe('refused');
		expect(broken.calls).toEqual(['refused:Error: SecurityError']);
	});

	it('reports a sign-in that cannot start', async () => {
		const a = app({
			startSignIn: async () => {
				throw 'offline';
			},
		});
		const outcome = await stepUp(a, async () => {
			throw 'step-up';
		});
		expect(outcome).toEqual({ status: 'refused', error: 'offline' });
	});

	it('lets beforeRetry stop the action after the sign-in', async () => {
		let runs = 0;
		const changed = new Error('changed');
		const run = stepUp(
			app(),
			async () => {
				runs += 1;
				throw 'step-up';
			},
			{
				beforeRetry: async () => {
					throw changed;
				},
			},
		);
		await expect(run).rejects.toBe(changed);
		expect(runs).toBe(1);
	});
});

describe('readStepUp', () => {
	it('reads the wire body and nothing else', () => {
		expect(readStepUp(STEP_UP_BODY)).toEqual(why);
		expect(readStepUp({ ...STEP_UP_BODY, signedInAt: null })).toEqual({
			signedInAt: null,
			window: 600,
		});
		expect(readStepUp({ code: 'step_up_required' })).toBeNull();
		expect(readStepUp({ code: 'other', window: 600 })).toBeNull();
		expect(readStepUp(null)).toBeNull();
		expect(readStepUp('step_up_required')).toBeNull();
	});
});

describe('wording helpers', () => {
	it('says how long ago and how recent', () => {
		expect([
			duration(45),
			duration(600),
			duration(82_800),
			duration(86_400),
			duration(3e5),
		]).toEqual(['45 s', '10 min', '23 h', '1 day', '3 days']);
		const now = why.signedInAt?.getTime() ?? 0;
		expect(stepUpReason(why, now + 23 * 3600_000)).toBe(
			'You signed in 23 h ago. This needs a sign-in within the last 10 min.',
		);
		expect(stepUpReason({ signedInAt: null, window: 600 })).toBe(
			'This session was not opened with a passkey. This needs a sign-in within the last 10 min.',
		);
	});
});
