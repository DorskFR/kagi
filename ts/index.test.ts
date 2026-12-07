import { describe, expect, it, vi } from 'vitest';
import { fromBase64url, toBase64url } from './base64url';
import {
	type Authenticator,
	autofillSupported,
	type CreationOptionsJSON,
	createPasskey,
	creationOptions,
	getPasskey,
	passkeyError,
	passkeysSupported,
	type RequestOptionsJSON,
	requestOptions,
	startAutofill,
} from './index';

const creation: CreationOptionsJSON = {
	publicKey: {
		rp: { name: 'kagi', id: 'kagi.example' },
		user: { id: 'c7IcLqms0xfttzM45pplFw', name: 'jeanne', displayName: 'Jeanne' },
		challenge: 'VgFBFOWc0yVBjYbIs0zOph0y1RWjszVWatT_NAQJl88',
		pubKeyCredParams: [
			{ type: 'public-key', alg: -7 },
			{ type: 'public-key', alg: -35 },
			{ type: 'public-key', alg: -257 },
		],
		timeout: 300000,
		excludeCredentials: [
			{ type: 'public-key', id: 'AQEBAQEBAQEBAQEBAQEBAQEBAQE' },
			{ type: 'public-key', id: 'AgI', transports: ['nfc', 'usb'] },
		],
		authenticatorSelection: {
			residentKey: 'preferred',
			requireResidentKey: false,
			userVerification: 'required',
		},
		attestation: 'none',
		extensions: {
			credentialProtectionPolicy: 'userVerificationRequired',
			enforceCredentialProtectionPolicy: false,
			uvm: true,
			credProps: true,
		},
	},
};

const signIn: RequestOptionsJSON = {
	publicKey: {
		challenge: 'en9guE02xY1j7HJMqP5ziprNXlOhDOAPQexzNy19k64',
		timeout: 300000,
		rpId: 'kagi.example',
		allowCredentials: [{ type: 'public-key', id: 'AQEBAQEBAQEBAQEBAQEBAQEBAQE' }],
		userVerification: 'required',
	},
};

const autofill: RequestOptionsJSON = {
	publicKey: {
		challenge: 'g1CIS8D73hOzxBVuwX-NTVRs-SjDNcDvWYC2QqUlAWc',
		timeout: 300000,
		rpId: 'kagi.example',
		allowCredentials: [],
		userVerification: 'required',
		extensions: { uvm: true },
	},
	mediation: 'conditional',
};

const bytes = (buffer: BufferSource | undefined) =>
	buffer instanceof ArrayBuffer ? [...new Uint8Array(buffer)] : undefined;
const raw = (...values: number[]) => new Uint8Array(values).buffer;

function fakeCredential(response: Record<string, unknown>): PublicKeyCredential {
	return {
		id: 'AQI',
		rawId: raw(1, 2),
		type: 'public-key',
		authenticatorAttachment: 'platform',
		response,
		getClientExtensionResults: () => ({ credProps: { rk: true } }),
	} as unknown as PublicKeyCredential;
}

describe('creationOptions', () => {
	it('decodes the binary fields and keeps the rest without native parsing', () => {
		const options = creationOptions(creation.publicKey);
		expect(bytes(options.challenge)).toEqual(bytes(fromBase64url(creation.publicKey.challenge)));
		expect(bytes(options.user.id)).toEqual(bytes(fromBase64url('c7IcLqms0xfttzM45pplFw')));
		expect(options.user.name).toBe('jeanne');
		expect(options.rp).toEqual({ name: 'kagi', id: 'kagi.example' });
		expect(options.pubKeyCredParams.map((p) => p.alg)).toEqual([-7, -35, -257]);
		expect(options.excludeCredentials?.map((d) => bytes(d.id))).toEqual([
			new Array(20).fill(1),
			[2, 2],
		]);
		expect(options.excludeCredentials?.[0]).not.toHaveProperty('transports');
		expect(options.excludeCredentials?.[1]?.transports).toEqual(['nfc', 'usb']);
		expect(options.authenticatorSelection?.residentKey).toBe('preferred');
		expect(options.extensions).toMatchObject({ credProps: true });
		expect(options.timeout).toBe(300000);
	});

	it('hands the JSON to the native parser when there is one', () => {
		const parsed = { challenge: raw(1) } as unknown as PublicKeyCredentialCreationOptions;
		const parseCreationOptionsFromJSON = vi.fn(() => parsed);
		expect(creationOptions(creation.publicKey, { parseCreationOptionsFromJSON })).toBe(parsed);
		expect(parseCreationOptionsFromJSON).toHaveBeenCalledWith(creation.publicKey);
	});
});

describe('requestOptions', () => {
	it('decodes the challenge and the allowed credentials', () => {
		const options = requestOptions(signIn.publicKey);
		expect(bytes(options.challenge)).toEqual(bytes(fromBase64url(signIn.publicKey.challenge)));
		expect(options.allowCredentials?.map((d) => bytes(d.id))).toEqual([new Array(20).fill(1)]);
		expect(options.rpId).toBe('kagi.example');
		expect(options.userVerification).toBe('required');
	});

	it('keeps an empty allow list for usernameless sign-in', () => {
		expect(requestOptions(autofill.publicKey).allowCredentials).toEqual([]);
	});

	it('hands the JSON to the native parser when there is one', () => {
		const parseRequestOptionsFromJSON = vi.fn(
			() => ({ challenge: raw(1) }) as unknown as PublicKeyCredentialRequestOptions,
		);
		requestOptions(signIn.publicKey, { parseRequestOptionsFromJSON });
		expect(parseRequestOptionsFromJSON).toHaveBeenCalledWith(signIn.publicKey);
	});
});

describe('createPasskey', () => {
	it('answers the JSON webauthn-rs reads when the browser has no toJSON', async () => {
		const create = vi.fn(async () =>
			fakeCredential({
				clientDataJSON: raw(123, 125),
				attestationObject: raw(0xa0),
				getTransports: () => ['hybrid', 'internal'],
			}),
		);
		const env: Authenticator = { credentials: { create, get: vi.fn() } };
		const answer = await createPasskey(creation, {}, env);
		expect(answer).toEqual({
			id: 'AQI',
			rawId: 'AQI',
			type: 'public-key',
			authenticatorAttachment: 'platform',
			response: {
				clientDataJSON: toBase64url(raw(123, 125)),
				attestationObject: 'oA',
				transports: ['hybrid', 'internal'],
			},
			clientExtensionResults: { credProps: { rk: true } },
		});
		const call = create.mock.calls[0] as unknown as [CredentialCreationOptions];
		expect(bytes(call[0].publicKey?.challenge)).toEqual(
			bytes(fromBase64url(creation.publicKey.challenge)),
		);
	});

	it('prefers the browser toJSON', async () => {
		const json = { id: 'native' };
		const credential = { ...fakeCredential({}), toJSON: () => json };
		const env: Authenticator = {
			credentials: { create: async () => credential as Credential, get: vi.fn() },
		};
		expect(await createPasskey(creation, {}, env)).toBe(json);
	});

	it('refuses where the browser has no passkeys', async () => {
		expect(passkeysSupported()).toBe(false);
		await expect(createPasskey(creation, {}, {})).rejects.toThrow('cannot use passkeys');
	});
});

describe('getPasskey', () => {
	const assertion = fakeCredential({
		clientDataJSON: raw(1),
		authenticatorData: raw(2),
		signature: raw(3),
		userHandle: raw(4),
	});

	it('runs a modal sign-in and encodes the assertion', async () => {
		const get = vi.fn(async (_: CredentialRequestOptions) => assertion as Credential);
		const answer = await getPasskey(signIn, {}, { credentials: { create: vi.fn(), get } });
		expect(get.mock.calls[0]?.[0]).not.toHaveProperty('mediation');
		expect(answer?.response).toEqual({
			clientDataJSON: 'AQ',
			authenticatorData: 'Ag',
			signature: 'Aw',
			userHandle: 'BA',
		});
	});

	it('asks for conditional mediation and answers null once aborted', async () => {
		const controller = new AbortController();
		const get = vi.fn(
			(request: CredentialRequestOptions) =>
				new Promise<Credential | null>((_, reject) => {
					request.signal?.addEventListener('abort', () =>
						reject(new DOMException('aborted', 'AbortError')),
					);
				}),
		);
		const pending = getPasskey(
			autofill,
			{ signal: controller.signal },
			{ credentials: { create: vi.fn(), get } },
		);
		await vi.waitFor(() => expect(get).toHaveBeenCalledOnce());
		expect(get.mock.calls[0]?.[0].mediation).toBe('conditional');
		controller.abort();
		expect(get.mock.calls[0]?.[0].signal?.aborted).toBe(true);
		expect(await pending).toBeNull();
	});

	it('still throws a modal sign-in that was aborted', async () => {
		const controller = new AbortController();
		controller.abort();
		const get = vi.fn(async () => {
			throw new DOMException('aborted', 'AbortError');
		});
		const env: Authenticator = { credentials: { create: vi.fn(), get } };
		await expect(getPasskey(signIn, { signal: controller.signal }, env)).rejects.toThrow();
	});
});

function deferred<T>() {
	let resolve: (value: T) => void = () => {};
	let reject: (e: unknown) => void = () => {};
	const promise = new Promise<T>((yes, no) => {
		resolve = yes;
		reject = no;
	});
	return { promise, resolve, reject };
}

/** An authenticator whose requests settle only when the test says so. */
function scripted() {
	const requests: {
		options: CredentialRequestOptions | CredentialCreationOptions;
		answer: ReturnType<typeof deferred<Credential | null>>;
	}[] = [];
	const request = (options: CredentialRequestOptions | CredentialCreationOptions) => {
		const answer = deferred<Credential | null>();
		requests.push({ options, answer });
		return answer.promise;
	};
	const get = vi.fn(request);
	const create = vi.fn(request);
	const settleAborted = (i: number) =>
		requests[i]?.answer.reject(new DOMException('aborted', 'AbortError'));
	return { env: { credentials: { create, get } } as Authenticator, requests, settleAborted };
}

const assertion = fakeCredential({
	clientDataJSON: raw(1),
	authenticatorData: raw(2),
	signature: raw(3),
});

describe('one passkey request at a time', () => {
	it('opens a modal sign-in only once the aborted autofill request settles', async () => {
		const { env, requests, settleAborted } = scripted();
		const picking = getPasskey(autofill, {}, env);
		await vi.waitFor(() => expect(requests).toHaveLength(1));
		const modal = getPasskey(signIn, {}, env);
		expect(requests[0]?.options.signal?.aborted).toBe(true);
		await Promise.resolve();
		expect(requests).toHaveLength(1);
		settleAborted(0);
		expect(await picking).toBeNull();
		await vi.waitFor(() => expect(requests).toHaveLength(2));
		expect(requests[1]?.options).not.toHaveProperty('mediation');
		requests[1]?.answer.resolve(assertion);
		expect((await modal)?.id).toBe('AQI');
	});

	it('opens the prompt before the first await when nothing else is open', () => {
		const { env, requests } = scripted();
		void getPasskey(signIn, {}, env);
		expect(requests).toHaveLength(1);
		const other = scripted();
		void createPasskey(creation, {}, other.env);
		expect(other.requests).toHaveLength(1);
	});

	it('waits at most a second for an aborted request that never settles', async () => {
		vi.useFakeTimers();
		try {
			const { env, requests } = scripted();
			void getPasskey(autofill, {}, env);
			await vi.waitFor(() => expect(requests).toHaveLength(1));
			void getPasskey(signIn, {}, env);
			await vi.advanceTimersByTimeAsync(999);
			expect(requests).toHaveLength(1);
			await vi.advanceTimersByTimeAsync(1);
			expect(requests).toHaveLength(2);
		} finally {
			vi.useRealTimers();
		}
	});

	it('withdraws autofill before a registration too', async () => {
		const { env, requests, settleAborted } = scripted();
		const picking = getPasskey(autofill, {}, env);
		await vi.waitFor(() => expect(requests).toHaveLength(1));
		void createPasskey(creation, {}, env);
		expect(requests[0]?.options.signal?.aborted).toBe(true);
		settleAborted(0);
		expect(await picking).toBeNull();
		await vi.waitFor(() => expect(requests).toHaveLength(2));
		expect(requests[1]?.options).toHaveProperty('publicKey.rp');
	});

	it('gives way to an open modal sign-in that succeeds', async () => {
		const { env, requests } = scripted();
		const modal = getPasskey(signIn, {}, env);
		await vi.waitFor(() => expect(requests).toHaveLength(1));
		const picking = getPasskey(autofill, {}, env);
		requests[0]?.answer.resolve(assertion);
		await modal;
		expect(await picking).toBeNull();
		expect(requests).toHaveLength(1);
	});

	it('offers autofill once a modal sign-in fails', async () => {
		const { env, requests } = scripted();
		const modal = getPasskey(signIn, {}, env);
		await vi.waitFor(() => expect(requests).toHaveLength(1));
		void getPasskey(autofill, {}, env);
		requests[0]?.answer.reject(new DOMException('no', 'NotAllowedError'));
		await expect(modal).rejects.toThrow();
		await vi.waitFor(() => expect(requests).toHaveLength(2));
		expect(requests[1]?.options).toHaveProperty('mediation', 'conditional');
	});

	it('replaces an autofill request with a newer one', async () => {
		const { env, requests, settleAborted } = scripted();
		const first = getPasskey(autofill, {}, env);
		await vi.waitFor(() => expect(requests).toHaveLength(1));
		void getPasskey(autofill, {}, env);
		expect(requests[0]?.options.signal?.aborted).toBe(true);
		settleAborted(0);
		expect(await first).toBeNull();
		await vi.waitFor(() => expect(requests).toHaveLength(2));
	});
});

describe('startAutofill', () => {
	const supported = { isConditionalMediationAvailable: async () => true };
	const challenge = { ceremony: 'c1', options: { publicKey: autofill.publicKey } };

	it('asks for conditional mediation and finishes with the picked passkey', async () => {
		const { env, requests } = scripted();
		const finish = vi.fn(async () => {});
		const failed = vi.fn();
		startAutofill(async () => challenge, finish, failed, { ...env, parsers: supported });
		await vi.waitFor(() => expect(requests).toHaveLength(1));
		expect(requests[0]?.options).toHaveProperty('mediation', 'conditional');
		requests[0]?.answer.resolve(assertion);
		await vi.waitFor(() => expect(finish).toHaveBeenCalledOnce());
		expect(finish.mock.calls[0]).toMatchObject([challenge, { id: 'AQI' }]);
		expect(failed).not.toHaveBeenCalled();
	});

	it('stops quietly', async () => {
		const { env, requests, settleAborted } = scripted();
		const finish = vi.fn(async () => {});
		const failed = vi.fn();
		const stop = startAutofill(async () => challenge, finish, failed, {
			...env,
			parsers: supported,
		});
		await vi.waitFor(() => expect(requests).toHaveLength(1));
		stop();
		stop();
		expect(requests[0]?.options.signal?.aborted).toBe(true);
		settleAborted(0);
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(finish).not.toHaveBeenCalled();
		expect(failed).not.toHaveBeenCalled();
	});

	it('hands over to a modal sign-in without a stop', async () => {
		const { env, requests, settleAborted } = scripted();
		const finish = vi.fn(async () => {});
		const failed = vi.fn();
		const withAutofill = { ...env, parsers: supported };
		startAutofill(async () => challenge, finish, failed, withAutofill);
		await vi.waitFor(() => expect(requests).toHaveLength(1));
		const modal = getPasskey(signIn, {}, withAutofill);
		settleAborted(0);
		await vi.waitFor(() => expect(requests).toHaveLength(2));
		requests[1]?.answer.resolve(assertion);
		expect((await modal)?.id).toBe('AQI');
		expect(finish).not.toHaveBeenCalled();
		expect(failed).not.toHaveBeenCalled();
	});

	it('reports a failure, and does nothing where autofill is missing', async () => {
		const failed = vi.fn();
		const { env } = scripted();
		startAutofill(
			async () => {
				throw new Error('start failed');
			},
			vi.fn(),
			failed,
			{ ...env, parsers: supported },
		);
		await vi.waitFor(() => expect(failed).toHaveBeenCalledWith(new Error('start failed')));
		const start = vi.fn(async () => challenge);
		startAutofill(start, vi.fn(), vi.fn(), env);
		await new Promise((resolve) => setTimeout(resolve, 0));
		expect(start).not.toHaveBeenCalled();
	});
});

describe('autofillSupported', () => {
	it('asks the browser when it can', async () => {
		const credentials = { create: vi.fn(), get: vi.fn() };
		const yes = { isConditionalMediationAvailable: async () => true };
		expect(await autofillSupported({ credentials, parsers: yes })).toBe(true);
		const broken = {
			isConditionalMediationAvailable: async () => {
				throw new Error('no');
			},
		};
		expect(await autofillSupported({ credentials, parsers: broken })).toBe(false);
		expect(await autofillSupported({ credentials })).toBe(false);
		expect(await autofillSupported()).toBe(false);
	});
});

describe('passkeyError', () => {
	it('explains the browser errors and falls back', () => {
		expect(passkeyError(new DOMException('x', 'NotAllowedError'), 'f')).toMatch(/cancelled/);
		expect(passkeyError(new DOMException('x', 'InvalidStateError'), 'f')).toMatch(/already/);
		expect(passkeyError(new Error('boom'), 'f')).toBe('boom');
		expect(passkeyError(42, 'fallback')).toBe('fallback');
	});
});
