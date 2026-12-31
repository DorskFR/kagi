import { expect, test, vi } from 'vitest';
import { type OwnerError, ownerClient, takeLinkToken } from './owner';

const answer = (status: number, body?: unknown) =>
	new Response(body === undefined ? null : JSON.stringify(body), { status });

function client(...answers: Response[]) {
	const fetch = vi.fn(async (_: unknown, _init?: RequestInit) => answers.shift() ?? answer(500));
	const create = vi.fn(async () => ({ id: 'created' }));
	const get = vi.fn(async () => ({ id: 'signed' }));
	const env = { fetch, create, get } as unknown as Parameters<typeof ownerClient>[0];
	const sent = () =>
		fetch.mock.calls.map(([path, init]) => [path, init?.body && JSON.parse(String(init.body))]);
	return { owner: ownerClient(env), create, get, sent };
}

const started = { ceremony: 'c', options: { publicKey: {} } };
const reason = (promise: Promise<unknown>) =>
	promise.then(
		() => 'worked',
		(error) => (error as OwnerError).reason,
	);

test('a link adds a passkey and says nothing about a session', async () => {
	const { owner, sent } = client(answer(200, started), answer(204));
	await owner.enrol('t', 'Phone');
	expect(sent()).toEqual([
		['/auth/passkey/link/start', { token: 't', name: 'Phone' }],
		['/auth/passkey/link/finish', { token: 't', ceremony: 'c', credential: { id: 'created' } }],
	]);
});

test('signing in answers the challenge', async () => {
	const { owner, sent } = client(answer(200, started), answer(204));
	await owner.signIn();
	expect(sent()[1]).toEqual([
		'/auth/passkey/login/finish',
		{ ceremony: 'c', credential: { id: 'signed' } },
	]);
});

test('signing out everywhere is one call of its own', async () => {
	const { owner, sent } = client(answer(204), answer(204));
	await owner.signOutEverywhere();
	await owner.signOut();
	expect(sent().map(([path]) => path)).toEqual([
		'/auth/passkey/logout/everywhere',
		'/auth/passkey/logout',
	]);
});

test('a dismissed dialog, an old sign-in and a dead link are told apart', async () => {
	const dismissed = client(answer(200, started));
	dismissed.get.mockRejectedValue(new DOMException('', 'NotAllowedError'));
	expect(await reason(dismissed.owner.signIn())).toBe('cancelled');

	const old = client(answer(403, { code: 'step_up_required', signedInAt: 60, window: 600 }));
	const error = await old.owner.add('Laptop').catch((e: unknown) => e);
	expect(error).toMatchObject({ reason: 'step_up', stepUp: { window: 600 } });

	expect(await reason(client(answer(401, { error: 'refused' })).owner.checkLink('t'))).toBe(
		'refused',
	);
	expect(await reason(client(answer(502)).owner.checkLink('t'))).toBe('failed');
});

test('the status is null while passkeys are off', async () => {
	expect(await client(answer(404, { error: 'not_found' })).owner.status()).toBeNull();
	const page = new Response('<!doctype html>', { status: 200 });
	expect(await client(page).owner.status()).toBeNull();
});

test('the token leaves the address', () => {
	const history = { state: null, replaceState: vi.fn() };
	expect(takeLinkToken({ pathname: '/enrol', hash: '#abc' }, history)).toBe('abc');
	expect(history.replaceState).toHaveBeenCalledWith(null, '', '/enrol');
});
