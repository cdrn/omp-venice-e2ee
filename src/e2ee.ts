/**
 * Venice end-to-end encryption for enclave-hosted (`e2ee-*`) models.
 *
 * Protocol: https://docs.venice.ai/guides/features/tee-e2ee-models
 *
 * Every message is encrypted on this machine to a key the model's enclave
 * attests to, and each streamed reply chunk is decrypted here, so Venice's API
 * relays ciphertext only. The exchange is ECDH on secp256k1, HKDF-SHA256, then
 * AES-256-GCM; a ciphertext is `hex(sender public key (65) ‖ nonce (12) ‖
 * ciphertext + tag)`.
 *
 * Trust: the enclave key is accepted when Venice reports the attestation as
 * verified and the TDX quote it returns binds that key and our fresh nonce in
 * its report data, with debug mode off. The quote's Intel signature chain is
 * NOT verified here — `verified` is Venice's statement that it checked it. This
 * keeps prompts out of Venice's request path and logs; it does not defend
 * against a provider that forges the attestation.
 *
 * Nothing falls back to plaintext: a request that cannot be attested or fully
 * encrypted, and a reply that is not ciphertext, fail.
 */

import { keccak_256 } from "@noble/hashes/sha3.js";
import * as secp256k1 from "@noble/secp256k1";

/** A `fetch`-compatible function; the same shape omp passes its transports. */
export type FetchImpl = ((input: string | URL | Request, init?: RequestInit) => Promise<Response>) & {
	preconnect?: typeof globalThis.fetch.preconnect;
};

function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

const HKDF_INFO = new TextEncoder().encode("ecdsa_encryption");
const PUBLIC_KEY_BYTES = 65;
const GCM_NONCE_BYTES = 12;
const GCM_TAG_BYTES = 16;
const MIN_CIPHERTEXT_BYTES = PUBLIC_KEY_BYTES + GCM_NONCE_BYTES + GCM_TAG_BYTES;
const ATTESTATION_NONCE_BYTES = 32;
/** How long an attested enclave key is reused before attesting again. */
const ATTESTATION_TTL_MS = 10 * 60_000;
const ATTESTATION_TIMEOUT_MS = 30_000;
/** How long a failed attestation is reported back before another attempt is made. */
const ATTESTATION_RETRY_MS = 30_000;
const CHAT_COMPLETIONS_SUFFIX = "/chat/completions";

// TDX quote v4 layout: a 48-byte header, then the TD report body. Offsets are
// from the start of the quote.
const QUOTE_HEADER_BYTES = 48;
const QUOTE_VERSION = 4;
const QUOTE_TEE_TYPE_TDX = 0x81;
const TD_ATTRIBUTES_OFFSET = QUOTE_HEADER_BYTES + 120;
const TD_ATTRIBUTES_DEBUG = 0x01;
const REPORT_DATA_OFFSET = QUOTE_HEADER_BYTES + 520;
const REPORT_DATA_BYTES = 64;
const ADDRESS_BYTES = 20;

/** Sampling and transport controls, sent in the clear when they are a number or a boolean. */
const SCALAR_PARAMS: Record<string, true> = {
	stream: true,
	store: true,
	max_tokens: true,
	max_completion_tokens: true,
	temperature: true,
	top_p: true,
	top_k: true,
	min_p: true,
	frequency_penalty: true,
	presence_penalty: true,
	repetition_penalty: true,
	seed: true,
};

/** Reasoning levels, sent in the clear. */
const REASONING_EFFORTS: Record<string, true> = {
	none: true,
	minimal: true,
	low: true,
	medium: true,
	high: true,
	xhigh: true,
	max: true,
};

/** Reply event fields the relay sets in the clear and the transport reads. */
const CHUNK_FIELDS = ["id", "object", "created", "model", "usage", "error"];

/** Option objects, sent in the clear reduced to their boolean and number entries. */
const OPTION_PARAMS: Record<string, true> = {
	reasoning: true,
	stream_options: true,
	thinking: true,
	chat_template_kwargs: true,
	venice_parameters: true,
};

/** A short machine token (an effort level, a flag name). Too small and too plain to carry prose. */
const TOKEN = /^[A-Za-z0-9_.-]{1,32}$/;
const MODEL_ID = /^[A-Za-z0-9_.:/-]{1,128}$/;

const MESSAGE_ROLES: Record<string, true> = { system: true, developer: true, user: true, assistant: true };

/** Request headers forwarded to Venice. Anything else the host or another plugin set is not sent. */
const FORWARDED_HEADERS = ["authorization", "content-type", "accept", "user-agent"];

/** Reply fields the enclave encrypts. Any other content-bearing reply field fails the request. */
const ENCRYPTED_REPLY_FIELDS: Record<string, true> = { content: true, reasoning_content: true, reasoning: true };

/** A request or reply that cannot be kept end-to-end encrypted. */
export class VeniceE2EEError extends Error {
	constructor(message: string) {
		super(`Venice E2EE: ${message}`);
		this.name = "VeniceE2EEError";
	}
}

function hexToBytes(hex: string, what: string): Uint8Array<ArrayBuffer> {
	if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) throw new VeniceE2EEError(`${what} is not hex`);
	return Uint8Array.from(Buffer.from(hex, "hex"));
}

function bytesToHex(bytes: Uint8Array): string {
	return Buffer.from(bytes.buffer, bytes.byteOffset, bytes.byteLength).toString("hex");
}

function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
	if (a.length !== b.length) return false;
	for (let i = 0; i < a.length; i++) {
		if (a[i] !== b[i]) return false;
	}
	return true;
}

/** AES-256-GCM key shared between `secretKey` and the holder of `publicKey`. */
async function deriveAesKey(secretKey: Uint8Array, publicKey: Uint8Array): Promise<CryptoKey> {
	let shared: Uint8Array;
	try {
		shared = secp256k1.getSharedSecret(secretKey, publicKey, false);
	} catch {
		throw new VeniceE2EEError("peer public key is not a valid secp256k1 point");
	}
	const material = await crypto.subtle.importKey("raw", shared.slice(1, 33), "HKDF", false, ["deriveKey"]);
	return crypto.subtle.deriveKey(
		{ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: HKDF_INFO },
		material,
		{ name: "AES-GCM", length: 256 },
		false,
		["encrypt", "decrypt"],
	);
}

/** Per-request key material: one client keypair, used for the request and its reply. */
interface RequestKeys {
	readonly publicKeyHex: string;
	readonly modelPublicKeyHex: string;
	encrypt(plaintext: string): Promise<string>;
	decrypt(ciphertextHex: string): Promise<string>;
}

/** Generates a fresh client keypair for one request to the enclave holding `modelPublicKey`. */
async function createRequestKeys(modelPublicKey: Uint8Array): Promise<RequestKeys> {
	const secretKey = secp256k1.utils.randomSecretKey();
	const publicKey = secp256k1.getPublicKey(secretKey, false);
	const requestKey = await deriveAesKey(secretKey, modelPublicKey);
	// The enclave encrypts each reply chunk to our public key from its own
	// ephemeral key; it may reuse that key across chunks.
	const replyKeys = new Map<string, CryptoKey>();
	return {
		publicKeyHex: bytesToHex(publicKey),
		modelPublicKeyHex: bytesToHex(modelPublicKey),
		async encrypt(plaintext) {
			const nonce = crypto.getRandomValues(new Uint8Array(GCM_NONCE_BYTES));
			const sealed = new Uint8Array(
				await crypto.subtle.encrypt(
					{ name: "AES-GCM", iv: nonce },
					requestKey,
					new TextEncoder().encode(plaintext),
				),
			);
			const out = new Uint8Array(PUBLIC_KEY_BYTES + GCM_NONCE_BYTES + sealed.length);
			out.set(publicKey, 0);
			out.set(nonce, PUBLIC_KEY_BYTES);
			out.set(sealed, PUBLIC_KEY_BYTES + GCM_NONCE_BYTES);
			return bytesToHex(out);
		},
		async decrypt(ciphertextHex) {
			const raw = hexToBytes(ciphertextHex, "reply content");
			if (raw.length < MIN_CIPHERTEXT_BYTES)
				throw new VeniceE2EEError("reply content is too short to be ciphertext");
			const senderKey = raw.subarray(0, PUBLIC_KEY_BYTES);
			const senderKeyHex = bytesToHex(senderKey);
			let key = replyKeys.get(senderKeyHex);
			if (!key) {
				key = await deriveAesKey(secretKey, senderKey);
				replyKeys.set(senderKeyHex, key);
			}
			try {
				const plain = await crypto.subtle.decrypt(
					{ name: "AES-GCM", iv: raw.subarray(PUBLIC_KEY_BYTES, PUBLIC_KEY_BYTES + GCM_NONCE_BYTES) },
					key,
					raw.subarray(PUBLIC_KEY_BYTES + GCM_NONCE_BYTES),
				);
				return new TextDecoder().decode(plain);
			} catch {
				throw new VeniceE2EEError("reply content failed authenticated decryption");
			}
		},
	};
}

/**
 * Checks an attestation response against the model and nonce we asked for and
 * returns the enclave's public key (65-byte uncompressed secp256k1).
 */
export function verifyVeniceAttestation(response: unknown, expected: { model: string; nonce: string }): Uint8Array {
	if (!isRecord(response)) throw new VeniceE2EEError("attestation response is not an object");
	if (response.verified !== true) throw new VeniceE2EEError("Venice did not report the attestation as verified");
	if (response.model !== expected.model) throw new VeniceE2EEError("attestation is for a different model");
	if (typeof response.nonce !== "string" || response.nonce.toLowerCase() !== expected.nonce) {
		throw new VeniceE2EEError("attestation nonce does not match the one sent");
	}

	const keyField = response.signing_key ?? response.signing_public_key;
	if (typeof keyField !== "string") throw new VeniceE2EEError("attestation carries no enclave key");
	// Some enclaves omit the uncompressed-point prefix.
	const publicKey = hexToBytes(keyField.length === 128 ? `04${keyField}` : keyField, "enclave key");
	if (
		publicKey.length !== PUBLIC_KEY_BYTES ||
		publicKey[0] !== 0x04 ||
		!secp256k1.utils.isValidPublicKey(publicKey, false)
	) {
		throw new VeniceE2EEError("enclave key is not an uncompressed secp256k1 public key");
	}

	if (response.tee_hardware !== "intel-tdx" || typeof response.intel_quote !== "string") {
		throw new VeniceE2EEError("attestation carries no Intel TDX quote");
	}
	// The API returns the quote as hex; Venice's guide describes it as base64.
	const encodedQuote = response.intel_quote;
	let quote: Uint8Array<ArrayBuffer>;
	if (/^[0-9a-fA-F]+$/.test(encodedQuote)) quote = hexToBytes(encodedQuote, "TDX quote");
	else if (/^[A-Za-z0-9+/]+={0,2}$/.test(encodedQuote)) quote = Uint8Array.from(Buffer.from(encodedQuote, "base64"));
	else throw new VeniceE2EEError("TDX quote is neither hex nor base64");
	if (quote.length < REPORT_DATA_OFFSET + REPORT_DATA_BYTES) throw new VeniceE2EEError("TDX quote is truncated");
	const view = new DataView(quote.buffer, quote.byteOffset, quote.byteLength);
	if (view.getUint16(0, true) !== QUOTE_VERSION || view.getUint32(4, true) !== QUOTE_TEE_TYPE_TDX) {
		throw new VeniceE2EEError("quote is not a version 4 TDX quote");
	}
	if ((quote[TD_ATTRIBUTES_OFFSET]! & TD_ATTRIBUTES_DEBUG) !== 0) {
		throw new VeniceE2EEError("enclave is running in debug mode");
	}

	// Report data binds the key and the nonce to this quote:
	// keccak-256 address of the key (20 bytes), zero padding (12), our nonce (32).
	const reportData = quote.subarray(REPORT_DATA_OFFSET, REPORT_DATA_OFFSET + REPORT_DATA_BYTES);
	const address = keccak_256(publicKey.subarray(1)).subarray(32 - ADDRESS_BYTES);
	const boundAddress = reportData.subarray(0, ADDRESS_BYTES);
	const padding = reportData.subarray(ADDRESS_BYTES, 32);
	if (!bytesEqual(boundAddress, address) || padding.some(byte => byte !== 0)) {
		throw new VeniceE2EEError("TDX quote is not bound to the enclave key");
	}
	if (!bytesEqual(reportData.subarray(32), hexToBytes(expected.nonce, "nonce"))) {
		throw new VeniceE2EEError("TDX quote is not bound to the nonce sent");
	}
	return publicKey;
}

/** An attestation in flight or settled. A failure is kept too, so it is not retried at once. */
interface Attestation {
	readonly publicKey: Promise<Uint8Array>;
	/** When a request must attest again. Set when the attempt settles. */
	expiresAt: number;
}

const attestations = new Map<string, Attestation>();

async function attest(base: FetchImpl, url: URL, model: string, authorization: string | null): Promise<Uint8Array> {
	const nonce = bytesToHex(crypto.getRandomValues(new Uint8Array(ATTESTATION_NONCE_BYTES)));
	const attestationUrl = new URL(url);
	attestationUrl.pathname = `${url.pathname.slice(0, -CHAT_COMPLETIONS_SUFFIX.length)}/tee/attestation`;
	attestationUrl.search = new URLSearchParams({ model, nonce }).toString();
	const response = await base(attestationUrl.href, {
		headers: authorization ? { Authorization: authorization } : undefined,
		signal: AbortSignal.timeout(ATTESTATION_TIMEOUT_MS),
	});
	if (!response.ok) throw new VeniceE2EEError(`attestation request failed with HTTP ${response.status}`);
	return verifyVeniceAttestation(await response.json(), { model, nonce });
}

function attestation(
	base: FetchImpl,
	cacheKey: string,
	url: URL,
	model: string,
	authorization: string | null,
): Attestation {
	const now = Date.now();
	const cached = attestations.get(cacheKey);
	if (cached && cached.expiresAt > now) return cached;
	for (const [key, entry] of attestations) {
		if (entry.expiresAt <= now) attestations.delete(key);
	}
	// Concurrent requests share the attempt in flight; it settles within the request timeout.
	const entry: Attestation = {
		publicKey: attest(base, url, model, authorization),
		expiresAt: Number.POSITIVE_INFINITY,
	};
	attestations.set(cacheKey, entry);
	entry.publicKey.then(
		() => {
			entry.expiresAt = Date.now() + ATTESTATION_TTL_MS;
		},
		() => {
			// The endpoint is tightly rate limited: a caller that retries the turn
			// gets this failure back until the pause is over, not a new request.
			entry.expiresAt = Date.now() + ATTESTATION_RETRY_MS;
		},
	);
	return entry;
}

/** Joins a Chat Completions message `content` into the single string the enclave decrypts. */
function flattenContent(content: unknown): string {
	if (typeof content === "string") return content;
	if (content === null || content === undefined) return "";
	if (!Array.isArray(content)) throw new VeniceE2EEError("message content has an unsupported shape");
	const parts: string[] = [];
	for (const part of content) {
		if (!isRecord(part) || part.type !== "text" || typeof part.text !== "string") {
			throw new VeniceE2EEError("only text content can be encrypted (images and files are not supported)");
		}
		parts.push(part.text);
	}
	return parts.join("\n");
}

/** Keeps the boolean and number entries of an option object; drops everything else. */
function contentFreeOptions(value: unknown): Record<string, unknown> {
	const kept: Record<string, unknown> = {};
	if (!isRecord(value)) return kept;
	for (const [name, entry] of Object.entries(value)) {
		if (!TOKEN.test(name)) continue;
		if (typeof entry === "boolean" || typeof entry === "number") {
			kept[name] = entry;
		}
	}
	return kept;
}

/**
 * Builds the request Venice receives: every message content as ciphertext, plus
 * the controls that cannot carry conversation content. Fields that are not on
 * the lists above are not sent.
 */
async function encryptRequest(params: Record<string, unknown>, keys: RequestKeys): Promise<Record<string, unknown>> {
	if (!Array.isArray(params.messages)) throw new VeniceE2EEError("request body is not a Chat Completions request");
	if (typeof params.model !== "string" || !MODEL_ID.test(params.model)) {
		throw new VeniceE2EEError("request names no valid model");
	}
	if (params.stream !== true) throw new VeniceE2EEError("only streaming requests are supported");
	if ((Array.isArray(params.tools) && params.tools.length > 0) || params.tool_choice !== undefined) {
		throw new VeniceE2EEError("native tool calls are sent outside the encryption");
	}

	const messages: { role: string; content: string }[] = [];
	for (const message of params.messages) {
		if (!isRecord(message) || typeof message.role !== "string") {
			throw new VeniceE2EEError("request carries a malformed message");
		}
		if (message.role === "tool" || message.tool_calls !== undefined || message.function_call !== undefined) {
			throw new VeniceE2EEError("native tool-call history is sent outside the encryption");
		}
		if (MESSAGE_ROLES[message.role] !== true) throw new VeniceE2EEError("request carries an unknown message role");
		// Only role and content are sent: provider extras such as replayed
		// reasoning would otherwise travel in the clear.
		messages.push({ role: message.role, content: await keys.encrypt(flattenContent(message.content)) });
	}

	const out: Record<string, unknown> = { model: params.model, messages };
	for (const [name, value] of Object.entries(params)) {
		if (SCALAR_PARAMS[name] === true) {
			if (typeof value === "number" || typeof value === "boolean") out[name] = value;
		} else if (OPTION_PARAMS[name] === true) {
			out[name] = contentFreeOptions(value);
		} else if (name === "reasoning_effort" && typeof value === "string" && REASONING_EFFORTS[value] === true) {
			out[name] = value;
		}
	}
	out.venice_parameters = { ...contentFreeOptions(params.venice_parameters), enable_e2ee: true };
	return out;
}

/**
 * Rebuilds one stream chunk from what the enclave encrypted. A message field
 * that carries anything else (a plaintext string, a structured tool call) fails
 * the request: it did not come through the encryption.
 */
async function decryptChunk(chunk: unknown, keys: RequestKeys): Promise<unknown> {
	if (!isRecord(chunk)) throw new VeniceE2EEError("reply event is not an object");
	// Identifiers, usage and errors come from the relay in the clear; nothing else is passed on.
	const out: Record<string, unknown> = {};
	for (const field of CHUNK_FIELDS) {
		if (chunk[field] !== undefined) out[field] = chunk[field];
	}
	if (!Array.isArray(chunk.choices)) return out;
	const choices: Record<string, unknown>[] = [];
	for (const choice of chunk.choices) {
		if (!isRecord(choice)) throw new VeniceE2EEError("reply carries a malformed choice");
		const rebuilt: Record<string, unknown> = {};
		if (typeof choice.index === "number") rebuilt.index = choice.index;
		if (typeof choice.finish_reason === "string" && TOKEN.test(choice.finish_reason)) {
			rebuilt.finish_reason = choice.finish_reason;
		}
		// The transport reads token accounting and upstream failure signals from the choice too.
		if (isRecord(choice.usage)) rebuilt.usage = choice.usage;
		if (typeof choice.native_finish_reason === "string" && TOKEN.test(choice.native_finish_reason)) {
			rebuilt.native_finish_reason = choice.native_finish_reason;
		}
		for (const holder of ["delta", "message"]) {
			const message = choice[holder];
			if (message === undefined || message === null) continue;
			if (!isRecord(message)) throw new VeniceE2EEError("reply carries a malformed message");
			const decrypted: Record<string, unknown> = {};
			for (const [field, value] of Object.entries(message)) {
				// Servers pad deltas with empty placeholders (`content: ""`, `tool_calls: []`).
				if (value === null || value === "" || (Array.isArray(value) && value.length === 0)) continue;
				if (field === "role" && typeof value === "string" && TOKEN.test(value)) decrypted.role = value;
				else if (ENCRYPTED_REPLY_FIELDS[field] === true && typeof value === "string") {
					decrypted[field] = await keys.decrypt(value);
				} else throw new VeniceE2EEError(`reply carries an unencrypted "${field.slice(0, 40)}" field`);
			}
			rebuilt[holder] = decrypted;
		}
		choices.push(rebuilt);
	}
	out.choices = choices;
	return out;
}

/**
 * Decrypts a Chat Completions SSE body. Events are framed as the SSE format
 * defines them (LF, CRLF or CR line ends; an event's `data` lines joined), so
 * this sees exactly the payload the transport would, and re-emitted one per
 * `data:` line. An event that is not JSON fails the request rather than being
 * forwarded unread.
 */
function decryptStream(body: ReadableStream<Uint8Array>, keys: RequestKeys): ReadableStream<Uint8Array> {
	const decoder = new TextDecoder();
	const encoder = new TextEncoder();
	let pending = "";
	/** How much of `pending` has been searched for a line end already. */
	let scanned = 0;
	let data: string[] = [];
	let done = false;
	const takeLine = async (line: string): Promise<string> => {
		if (done) return "";
		if (line !== "") {
			// Comments and the `event`, `id` and `retry` fields carry nothing the transport reads.
			if (line.startsWith("data:")) data.push(line.startsWith("data: ") ? line.slice(6) : line.slice(5));
			return "";
		}
		const payload = data.join("\n");
		data = [];
		if (payload === "") return "";
		if (payload === "[DONE]") {
			done = true;
			return "data: [DONE]\n\n";
		}
		let chunk: unknown;
		try {
			chunk = JSON.parse(payload);
		} catch {
			throw new VeniceE2EEError("reply carries an event that is not JSON");
		}
		return `data: ${JSON.stringify(await decryptChunk(chunk, keys))}\n\n`;
	};
	const takeLines = async (end: boolean): Promise<string> => {
		let out = "";
		let start = 0;
		let i = scanned;
		for (; i < pending.length; i++) {
			const char = pending.charCodeAt(i);
			if (char !== 10 && char !== 13) continue;
			// A CR ending the buffer may be the first half of a CRLF still in transit.
			if (char === 13 && i === pending.length - 1 && !end) break;
			out += await takeLine(pending.slice(start, i));
			if (char === 13 && pending.charCodeAt(i + 1) === 10) i++;
			start = i + 1;
		}
		scanned = i - start;
		pending = pending.slice(start);
		return out;
	};
	return body.pipeThrough(
		new TransformStream<Uint8Array, Uint8Array>({
			async transform(bytes, controller) {
				pending += decoder.decode(bytes, { stream: true });
				const out = await takeLines(false);
				if (out.length > 0) controller.enqueue(encoder.encode(out));
			},
			async flush(controller) {
				pending += decoder.decode();
				// A body may end without a final line end or blank line.
				const out = (await takeLines(true)) + (await takeLine(pending)) + (await takeLine(""));
				if (out.length > 0) controller.enqueue(encoder.encode(out));
			},
		}),
	);
}

/**
 * Wraps a Chat Completions fetch for a Venice E2EE model: attests the enclave,
 * encrypts the request and decrypts the streamed reply.
 */
export function wrapFetchForVeniceE2EE(base: FetchImpl): FetchImpl {
	const wrapped: FetchImpl = async (input, init) => {
		const href = typeof input === "string" ? input : input instanceof URL ? input.href : undefined;
		const body = init?.body;
		if (href === undefined || typeof body !== "string") {
			throw new VeniceE2EEError("request cannot be encrypted (unexpected request shape)");
		}
		const url = new URL(href);
		if (!url.pathname.endsWith(CHAT_COMPLETIONS_SUFFIX) || url.search !== "") {
			throw new VeniceE2EEError("only plain Chat Completions requests can be encrypted");
		}
		const params: unknown = JSON.parse(body);
		if (!isRecord(params) || typeof params.model !== "string" || !MODEL_ID.test(params.model)) {
			throw new VeniceE2EEError("request body is not a Chat Completions request");
		}
		const supplied = new Headers(init?.headers);
		const headers = new Headers();
		for (const name of FORWARDED_HEADERS) {
			const value = supplied.get(name);
			if (value !== null) headers.set(name, value);
		}
		const authorization = headers.get("authorization");
		// Keyed by credential too, so one account's failed attestation does not hold up another's.
		const cacheKey = `${url.origin}${url.pathname}\u0000${params.model}\u0000${Bun.hash(authorization ?? "")}`;
		const attested = attestation(base, cacheKey, url, params.model, authorization);
		const keys = await createRequestKeys(await attested.publicKey);
		headers.set("X-Venice-TEE-Client-Pub-Key", keys.publicKeyHex);
		headers.set("X-Venice-TEE-Model-Pub-Key", keys.modelPublicKeyHex);
		headers.set("X-Venice-TEE-Signing-Algo", "ecdsa");

		const encrypted = JSON.stringify(await encryptRequest(params, keys));
		const response = await base(input, { ...init, headers, body: encrypted });
		if (!response.ok) {
			// A rejected request may mean the enclave restarted with a new key, so
			// attest again next time, unless a newer attestation already replaced
			// the one this request used. Throttling and server faults say nothing
			// about the key, and the attestation endpoint is itself rate limited.
			const rejected = response.status >= 400 && response.status < 500 && response.status !== 408;
			if (rejected && response.status !== 429 && attestations.get(cacheKey) === attested) {
				attestations.delete(cacheKey);
			}
			return response;
		}
		if (!response.body) return response;
		return new Response(decryptStream(response.body, keys), {
			status: response.status,
			statusText: response.statusText,
			headers: response.headers,
		});
	};
	if (base.preconnect) wrapped.preconnect = base.preconnect;
	return wrapped;
}

/** Test hook: forgets every attested enclave key. */
export function resetVeniceE2EEForTesting(): void {
	attestations.clear();
}
