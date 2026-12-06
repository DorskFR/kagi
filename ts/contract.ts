import type { Authenticator } from './index';
import { type StepUpApp, type StepUpOutcome, stepUp } from './stepup';

/** The hooks that face the person; the contract plays the person. */
export type ContractUser = Pick<
	StepUpApp,
	'confirmIdentity' | 'noPasskeyHere' | 'refused' | 'resume'
>;

export type ContractSubject = {
	/**
	 * The app's own `StepUpApp` (its `stepUpOf`, sign-in routes, `assert` and `dismissed`) with
	 * the four person-facing hooks taken from `user`, and its passkey dialog run on `env`.
	 */
	app(user: ContractUser, env: Authenticator): StepUpApp;
	/** An app action its server refuses with its step-up answer until a sign-in has finished. */
	guarded(): Promise<unknown>;
	/** The server refuses the next sign-in answer. */
	refuseNextSignIn(): void;
};

export type ContractCase = { name: string; run(subject: ContractSubject): Promise<void> };

type Script = {
	confirm?: 'sign-in' | 'cancel';
	dialogs?: ('pick' | 'dismiss')[];
	noPasskey?: ('retry' | 'cancel')[];
	resume?: 'continue' | 'cancel';
};

const b64 = (s: string) => btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

function credential(): Credential {
	const json = {
		id: 'a2FnaS1jb250cmFjdA',
		rawId: 'a2FnaS1jb250cmFjdA',
		type: 'public-key',
		authenticatorAttachment: null,
		response: {
			clientDataJSON: b64('{"type":"webauthn.get"}'),
			authenticatorData: b64('authenticator-data'),
			signature: b64('signature'),
			userHandle: null,
		},
		clientExtensionResults: {},
	};
	return { id: json.id, type: json.type, toJSON: () => json } as unknown as Credential;
}

async function play(subject: ContractSubject, script: Script, opensDialog = false) {
	const log: string[] = [];
	const dialogs = [...(script.dialogs ?? ['pick'])];
	const noPasskey = [...(script.noPasskey ?? [])];
	const env: Authenticator = {
		credentials: {
			create: () => Promise.reject(new Error('the contract never creates a passkey')),
			get: async () => {
				const next = dialogs.shift() ?? 'pick';
				log.push(`dialog:${next}`);
				if (next === 'dismiss') throw new DOMException('dismissed', 'NotAllowedError');
				return credential();
			},
		},
	};
	const user: ContractUser = {
		confirmIdentity: async (why) => {
			log.push('confirm');
			if (!(why.window > 0)) throw new Error(`step-up window was ${why.window}`);
			return script.confirm ?? 'sign-in';
		},
		noPasskeyHere: async () => {
			log.push('no-passkey');
			return noPasskey.shift() ?? 'cancel';
		},
		refused: () => {
			log.push('refused');
		},
		resume: async () => {
			log.push('resume');
			return script.resume ?? 'continue';
		},
	};
	const action = async () => {
		log.push('action');
		return subject.guarded();
	};
	const outcome: StepUpOutcome<unknown> = await stepUp(subject.app(user, env), action, {
		opensDialog,
	});
	return { log, outcome };
}

function expect(what: string, got: unknown, want: unknown) {
	if (JSON.stringify(got) !== JSON.stringify(want))
		throw new Error(`${what}: expected ${JSON.stringify(want)}, got ${JSON.stringify(got)}`);
}

/**
 * The step-up contract. Run every case against a fresh subject from the app's test runner:
 * `for (const c of stepUpContract) test(c.name, () => c.run(subject()))`.
 */
export const stepUpContract: ContractCase[] = [
	{
		name: 'the step-up is its own step, asked before any passkey dialog, then the action runs',
		async run(subject) {
			const { log, outcome } = await play(subject, {});
			expect('order', log, ['action', 'confirm', 'dialog:pick', 'action']);
			expect('outcome', outcome.status, 'done');
		},
	},
	{
		name: 'declining the step-up opens no dialog and does not run the action again',
		async run(subject) {
			const { log, outcome } = await play(subject, { confirm: 'cancel' });
			expect('order', log, ['action', 'confirm']);
			expect('outcome', outcome.status, 'cancelled');
		},
	},
	{
		name: 'a dismissed dialog or no passkey on this device leads to recovery, which may retry',
		async run(subject) {
			const { log, outcome } = await play(subject, {
				dialogs: ['dismiss', 'pick'],
				noPasskey: ['retry'],
			});
			expect('order', log, [
				'action',
				'confirm',
				'dialog:dismiss',
				'no-passkey',
				'dialog:pick',
				'action',
			]);
			expect('outcome', outcome.status, 'done');
		},
	},
	{
		name: 'leaving recovery stops there',
		async run(subject) {
			const { log, outcome } = await play(subject, { dialogs: ['dismiss'], noPasskey: ['cancel'] });
			expect('order', log, ['action', 'confirm', 'dialog:dismiss', 'no-passkey']);
			expect('outcome', outcome.status, 'cancelled');
		},
	},
	{
		name: 'a refused sign-in is reported and the action is not run again',
		async run(subject) {
			subject.refuseNextSignIn();
			const { log, outcome } = await play(subject, {});
			expect('order', log, ['action', 'confirm', 'dialog:pick', 'refused']);
			expect('outcome', outcome.status, 'refused');
		},
	},
	{
		name: 'an action that opens its own dialog waits for another press after the sign-in',
		async run(subject) {
			const go = await play(subject, {}, true);
			expect('order', go.log, ['action', 'confirm', 'dialog:pick', 'resume', 'action']);
			expect('outcome', go.outcome.status, 'done');
		},
	},
	{
		name: 'not pressing again leaves the action undone',
		async run(subject) {
			const { log, outcome } = await play(subject, { resume: 'cancel' }, true);
			expect('order', log, ['action', 'confirm', 'dialog:pick', 'resume']);
			expect('outcome', outcome.status, 'cancelled');
		},
	},
];
