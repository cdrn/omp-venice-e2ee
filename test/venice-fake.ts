import { keccak_256 } from "@noble/hashes/sha3.js";
import * as secp256k1 from "@noble/secp256k1";
import type { FetchImpl } from "../src/e2ee";

const HKDF_INFO = new TextEncoder().encode("ecdsa_encryption");

async function aesKey(secretKey: Uint8Array, publicKey: Uint8Array): Promise<CryptoKey> {
	const shared = secp256k1.getSharedSecret(secretKey, publicKey, false).slice(1, 33);
	const material = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
	return crypto.subtle.deriveKey(
		{ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: HKDF_INFO },
		material,
		{ name: "AES-GCM", length: 256 },
		false,
		["encrypt", "decrypt"],
	);
}

/** The enclave's side of the protocol, written against Venice's documented wire format. */
export class Enclave {
	readonly secretKey = secp256k1.utils.randomSecretKey();
	readonly publicKey = secp256k1.getPublicKey(this.secretKey, false);

	/** A TDX v4 quote whose report data binds `key` and `nonce`. */
	quote(nonce: string, options: { key?: Uint8Array; debug?: boolean } = {}): string {
		const quote = new Uint8Array(48 + 584 + 64);
		const view = new DataView(quote.buffer);
		view.setUint16(0, 4, true);
		view.setUint16(2, 2, true);
		view.setUint32(4, 0x81, true);
		if (options.debug) quote[48 + 120] = 0x01;
		const address = keccak_256((options.key ?? this.publicKey).subarray(1)).subarray(12);
		quote.set(address, 48 + 520);
		quote.set(Buffer.from(nonce, "hex"), 48 + 520 + 32);
		return Buffer.from(quote).toString("hex");
	}

	attestation(model: string, nonce: string, overrides: Record<string, unknown> = {}): Record<string, unknown> {
		return {
			verified: true,
			model,
			nonce,
			tee_hardware: "intel-tdx",
			signing_key: Buffer.from(this.publicKey).toString("hex"),
			intel_quote: this.quote(nonce),
			...overrides,
		};
	}

	async open(ciphertextHex: string): Promise<string> {
		const raw = Buffer.from(ciphertextHex, "hex");
		const key = await aesKey(this.secretKey, raw.subarray(0, 65));
		const plain = await crypto.subtle.decrypt({ name: "AES-GCM", iv: raw.subarray(65, 77) }, key, raw.subarray(77));
		return new TextDecoder().decode(plain);
	}

	/** Encrypts a reply chunk to the client key from the request headers, from a fresh ephemeral key. */
	async seal(text: string, clientPublicKeyHex: string): Promise<string> {
		const ephemeral = secp256k1.utils.randomSecretKey();
		const key = await aesKey(ephemeral, Buffer.from(clientPublicKeyHex, "hex"));
		const iv = crypto.getRandomValues(new Uint8Array(12));
		const sealed = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, key, new TextEncoder().encode(text));
		return Buffer.concat([secp256k1.getPublicKey(ephemeral, false), iv, new Uint8Array(sealed)]).toString("hex");
	}
}

export interface ChatCall {
	body: Record<string, unknown>;
	rawBody: string;
	headers: Headers;
}

/** A stand-in for Venice's API in front of `enclave`. `reply` builds the SSE body for a chat request. */
export function veniceApi(
	enclave: Enclave,
	options: {
		attestation?: (model: string, nonce: string) => Record<string, unknown> | Response;
		reply?: (call: ChatCall) => Promise<Response> | Response;
	} = {},
): { fetch: FetchImpl; chats: ChatCall[]; attestations: number } {
	const state = { chats: [] as ChatCall[], attestations: 0 };
	const fetch: FetchImpl = async (input, init) => {
		const url = new URL(String(input));
		if (url.pathname.endsWith("/models")) {
			return Response.json({ data: [
				{ id: "e2ee-glm-5-3-flash", model_spec: { capabilities: { e2eeProtocols: ["v1"] } } },
			] });
		}
		if (url.pathname.endsWith("/tee/attestation")) {
			state.attestations++;
			const model = url.searchParams.get("model") ?? "";
			const nonce = url.searchParams.get("nonce") ?? "";
			const attestation = options.attestation?.(model, nonce) ?? enclave.attestation(model, nonce);
			return attestation instanceof Response ? attestation : Response.json(attestation);
		}
		const rawBody = String(init?.body);
		const call: ChatCall = { body: JSON.parse(rawBody), rawBody, headers: new Headers(init?.headers) };
		state.chats.push(call);
		return (await options.reply?.(call)) ?? sse([{ choices: [{ delta: {}, finish_reason: "stop" }] }]);
	};
	return {
		fetch,
		chats: state.chats,
		get attestations() {
			return state.attestations;
		},
	};
}

/** An SSE response delivered in `splitEvery`-byte network chunks, so events straddle chunk boundaries. */
export function sse(events: unknown[], splitEvery = 7): Response {
	const text = `${events.map(event => `data: ${JSON.stringify(event)}\n\n`).join("")}data: [DONE]\n\n`;
	const bytes = new TextEncoder().encode(text);
	const body = new ReadableStream<Uint8Array>({
		start(controller) {
			for (let offset = 0; offset < bytes.length; offset += splitEvery) {
				controller.enqueue(bytes.subarray(offset, offset + splitEvery));
			}
			controller.close();
		},
	});
	return new Response(body, { status: 200, headers: { "content-type": "text/event-stream" } });
}
