import { describe, expect, it } from "bun:test";
import { randomBytes } from "node:crypto";
import { xchacha20poly1305 } from "@noble/ciphers/chacha";
import { ed25519, edwardsToMontgomeryPriv, x25519 } from "@noble/curves/ed25519";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";
import { streamOpenAICompletions } from "@oh-my-pi/pi-ai/providers/openai-completions";
import { getBundledModel } from "@oh-my-pi/pi-catalog/models";
import { VeniceE2EEError } from "../src/e2ee";
import { type SealedKey, wrapSealedFetch } from "../src/sealed";

const ROOT = "https://api.venice.ai/api/v1";
const CHAT = `${ROOT}/chat/completions`;
const MODEL = "e2ee-test-model";
const SSE = { "content-type": "text/event-stream; charset=utf-8" };
const DONE = "data: [DONE]\n\n";
const STALE = { error: { code: "e2ee_attestation_stale" } };
const FINISH = {
	choices: [{ delta: {}, finish_reason: "stop" }],
	usage: { prompt_tokens: 4, completion_tokens: 2, prompt_tokens_details: { cached_tokens: 1 } },
};

function chat(params: Record<string, unknown> = {}): RequestInit {
	return {
		method: "POST",
		headers: { authorization: "Bearer test-key" },
		body: JSON.stringify({ model: MODEL, stream: true, messages: [{ role: "user", content: "SECRET" }], ...params }),
	};
}

/** Independent test worker: open the SDK's v4 wire bytes and authenticate small reply frames to that request. */
function worker(upstreamModel = "vendor/model-1") {
	const seed = randomBytes(32);
	const key: SealedKey = {
		upstreamModel,
		modelKey: { publicKey: Buffer.from(ed25519.getPublicKey(seed)).toString("hex"), signingAlgo: "ed25519" },
	};
	function open(init: RequestInit) {
		const clientKey = Buffer.from(new Headers(init.headers).get("x-venice-tee-client-pub-key")!, "hex");
		const outer = JSON.parse(String(init.body));
		const stream = Number(outer.stream);
		const blob = Buffer.from(outer.encrypted_request, "hex");
		const secret = x25519.getSharedSecret(edwardsToMontgomeryPriv(seed), blob.subarray(0, 32));
		const requestKey = hkdf(sha256, secret, undefined, Buffer.from("ed25519_encryption"), 32);
		const aad = Buffer.concat([
			Buffer.from("nearai-e2ee-request-v4\x02"), clientKey,
			Buffer.from(`\0/v1/chat/completions\0${outer.model}\0`), Buffer.from([stream]),
		]);
		const frame = Buffer.from(xchacha20poly1305(requestKey, blob.subarray(32, 56), aad).decrypt(blob.subarray(56)));
		const requestNonce = frame.subarray(9, 25);
		const inner = JSON.parse(frame.toString("utf8", 29, 29 + frame.readUInt32BE(25)));
		const salt = randomBytes(16);
		const info = Buffer.concat([Buffer.from("nearai-e2ee-response-key-v4\x02"), clientKey, Buffer.of(0), requestNonce]);
		const replyKey = hkdf(sha256, secret, salt, info, 32);
		let count = 0;
		// 1 = JSON, 2 = SSE event, 3 = authenticated end, 4 = authenticated abort.
		function seal(kind: 1 | 2 | 3 | 4, payload: object) {
			const seq = Buffer.alloc(8);
			seq.writeBigUInt64BE(BigInt(count));
			if (kind === 2) count++;
			const aad = Buffer.concat([
				Buffer.from("nearai-e2ee-response-v4\x02"), clientKey, Buffer.of(0), requestNonce, Buffer.of(0), salt,
				Buffer.from("\0/v1/chat/completions\0"), Buffer.of(stream, 0, kind, 0), seq, Buffer.of(kind === 2 ? 0 : 1),
			]);
			const bytes = Buffer.from(JSON.stringify(payload));
			const padded = Buffer.alloc(Math.ceil((bytes.length + 4) / 64) * 64);
			padded.writeUInt32BE(bytes.length);
			padded.set(bytes, 4);
			const nonce = randomBytes(24);
			const ciphertext = xchacha20poly1305(replyKey, nonce, aad).encrypt(padded);
			return Buffer.concat([salt, nonce, ciphertext]).toString("hex");
		}
		return {
			inner,
			outer,
			json: (payload: object) => Response.json({ encrypted_response: seal(1, payload) }),
			event: (payload: object) => `data: {"encrypted_event":"${seal(2, payload)}"}\n\n`,
			end: () => `data: {"encrypted_end":"${seal(3, { chunk_count: count })}"}\n\n`,
			abort: () => {
				const error = { message: "worker stopped", type: "error", code: null };
				return `data: {"encrypted_abort":"${seal(4, { chunk_count: count, error })}"}\n\n`;
			},
		};
	}
	return { key, open };
}

describe("Venice near-v4 transport", () => {
	it("seals native tools, history and controls while routing by the Venice id and attested upstream model", async () => {
		const enclave = worker();
		const call = { id: "c1", type: "function", function: { name: "read_SECRET", arguments: '{"path":"SECRET"}' } };
		const params = {
			messages: [
				{ role: "system", content: "SYSTEM-SECRET" },
				{ role: "user", content: [{ type: "text", text: "USER-SECRET" }] },
				{ role: "assistant", content: null, tool_calls: [call], reasoning_content: "THOUGHT-SECRET" },
				{ role: "tool", tool_call_id: "c1", content: "RESULT-SECRET" },
			],
			tools: [{ type: "function", function: { name: "read_SECRET", parameters: { type: "object" } } }],
			tool_choice: "required",
			stream_options: { include_usage: true },
			temperature: 0.3,
		};
		const request = chat({ ...params, venice_parameters: { enable_e2ee: true } });
		const signal = new AbortController().signal;
		const fetch = wrapSealedFetch(async (input, init) => {
			expect(String(input)).toBe(CHAT);
			expect(init?.method).toBe("POST");
			expect(init?.signal).toBe(signal);
			expect(init?.redirect).toBe("error");
			const headers = new Headers(init?.headers);
			expect(headers.get("authorization")).toBe("Bearer test-key");
			expect(headers.get("x-venice-model-id")).toBe(MODEL);
			expect(headers.get("x-venice-tee-e2ee-version")).toBe("near-v4");
			expect(headers.get("x-venice-tee-signing-algo")).toBe("ed25519");
			expect(headers.get("x-venice-tee-client-pub-key")).toMatch(/^[0-9a-f]{64}$/);
			expect(headers.get("x-venice-tee-model-pub-key")).toBe(enclave.key.modelKey.publicKey);
			expect(headers.has("x-encrypt-all-fields")).toBe(false);
			expect(JSON.stringify([...headers])).not.toContain("SECRET");
			expect(String(init!.body)).not.toContain("SECRET");
			const reply = enclave.open(init!);
			expect(Object.keys(reply.outer).sort()).toEqual(["encrypted_request", "model", "stream"]);
			expect(reply.outer.model).toBe(enclave.key.upstreamModel);
			expect(reply.inner).toEqual({ ...params, model: enclave.key.upstreamModel, stream: true });
			const data = reply.event({ choices: [{ delta: { tool_calls: [call] }, finish_reason: "tool_calls" }] });
			return new Response(data + reply.end() + DONE, { headers: SSE });
		}, MODEL, async root => {
			expect(root).toBe(ROOT);
			return enclave.key;
		});
		const result = await fetch(new URL(CHAT), {
			...request,
			signal,
			redirect: "follow",
			headers: {
				authorization: "Bearer test-key",
				"x-session": "SECRET",
				"x-encrypt-all-fields": "true",
				"x-venice-model-id": "SECRET",
			},
		});
		expect(await result.text()).toBe(`data: ${JSON.stringify({ choices: [{ delta: { tool_calls: [call] }, finish_reason: "tool_calls" }] })}\n\n${DONE}`);
	});

	it("streams authenticated text before EOF but never releases tool calls or a finish on a truncated tail", async () => {
		const enclave = worker();
		let source!: ReadableStreamDefaultController<Uint8Array>;
		const fetch = wrapSealedFetch(async (_, init) => {
			const reply = enclave.open(init!);
			const text = reply.event({ choices: [{ delta: { content: "Héllo" } }] });
			const tools = reply.event({ choices: [{ delta: { tool_calls: [{ id: "c1" }] } }] });
			return new Response(new ReadableStream<Uint8Array>({
				start(controller) {
					source = controller;
					controller.enqueue(Buffer.from(text.slice(0, 20)));
					controller.enqueue(Buffer.from(text.slice(20) + tools + reply.event(FINISH)));
				},
			}), { headers: SSE });
		}, MODEL, async () => enclave.key);
		const reader = (await fetch(CHAT, chat())).body!.getReader();
		const first = new TextDecoder().decode((await reader.read()).value);
		expect(first).toContain("Héllo");
		expect(first).not.toContain("tool_calls");
		expect(first).not.toContain("finish_reason");
		source.close();
		await expect(reader.read()).rejects.toThrow();
	});

	it("does not let omp accept a finish-with-usage event without authenticated EOF", async () => {
		const enclave = worker();
		const model = getBundledModel<"openai-completions">("venice", "e2ee-glm-5-3-flash");
		const fetch = wrapSealedFetch(async (_, init) => {
			const reply = enclave.open(init!);
			const text = reply.event({ choices: [{ delta: { content: "partial reply" } }] });
			return new Response(text + reply.event(FINISH), { headers: SSE });
		}, model.requestModelId ?? model.id, async () => enclave.key);
		const result = await streamOpenAICompletions(model, {
			messages: [{ role: "user", content: "question", timestamp: 0 }],
		}, { apiKey: "test-key", fetch }).result();
		expect(result.stopReason).toBe("error");
	});

	it("rejects plaintext, invalid ciphertext, aborts, missing terminal frames and injected trailing data", async () => {
		const enclave = worker();
		type Reply = { event(payload: object): string; end(): string; abort(): string };
		const replies: ((reply: Reply) => string)[] = [
			() => `data: ${JSON.stringify(FINISH)}\n\n${DONE}`,
			() => 'data: {"encrypted_event":"deadbeef"}\n\n',
			reply => reply.event(FINISH) + DONE,
			reply => reply.event(FINISH) + reply.end(),
			reply => reply.event(FINISH) + reply.abort(),
			reply => reply.event(FINISH) + reply.end() + DONE + "data: {}\n\n",
		];
		for (const makeReply of replies) {
			const fetch = wrapSealedFetch(async (_, init) => {
				const reply = enclave.open(init!);
				return new Response(makeReply(reply), { headers: SSE });
			}, MODEL, async () => enclave.key);
			const response = await fetch(CHAT, chat());
			await expect(response.text()).rejects.toThrow();
		}
		const plaintext = wrapSealedFetch(async () => Response.json(FINISH), MODEL, async () => enclave.key);
		await expect(plaintext(CHAT, chat())).rejects.toThrow();
		await expect(plaintext(CHAT, chat({ stream: false }))).rejects.toThrow();
	});

	it("re-attests only the stale object and reseals to a fresh worker before decrypting a JSON reply", async () => {
		const first = worker();
		const next = worker("vendor/model-2");
		const keys: (SealedKey | undefined)[] = [];
		const clients: string[] = [];
		const result = { choices: [{ message: { role: "assistant", content: "private reply" } }] };
		const fetch = wrapSealedFetch(async (_, init) => {
			clients.push(new Headers(init!.headers).get("x-venice-tee-client-pub-key")!);
			const current = clients.length === 1 ? first : next;
			const reply = current.open(init!);
			expect(reply.inner.model).toBe(current.key.upstreamModel);
			expect(reply.inner.messages[0].content).toBe("SECRET");
			return current === first ? Response.json(STALE, { status: 421 }) : reply.json(result);
		}, MODEL, async (_, stale) => {
			keys.push(stale);
			return stale ? next.key : first.key;
		});
		expect(await (await fetch(CHAT, chat({ stream: false }))).json()).toEqual(result);
		expect(keys).toHaveLength(2);
		expect(keys[0]).toBeUndefined();
		expect(keys[1]).toBe(first.key);
		expect(clients[0]).not.toBe(clients[1]);
	});

	it("preserves HTTP errors and never retries twice, on a different 421 code, or on a different status", async () => {
		const enclave = worker();
		for (const [status, body, attempts] of [[421, STALE, 2], [421, { error: { code: "other" } }, 1], [429, STALE, 1]] as const) {
			let lookups = 0;
			const fetch = wrapSealedFetch(async () => Response.json(body, { status }), MODEL, async () => {
				lookups++;
				return enclave.key;
			});
			const response = await fetch(CHAT, chat());
			expect(response.status).toBe(status);
			expect(await response.json()).toEqual(body);
			expect(lookups).toBe(attempts);
		}
	});

	it("rejects unsafe routes, mismatched models and non-text input before any key lookup or POST", async () => {
		const unexpected = async (): Promise<never> => { throw new Error("unexpected network call"); };
		const fetch = wrapSealedFetch(unexpected, MODEL, unexpected);
		for (const url of [CHAT + "?secret", CHAT + "#secret", ROOT + "/responses", CHAT.replace("https:", "http:"), CHAT.replace("//", "//user:pw@")]) {
			await expect(fetch(url, chat())).rejects.toBeInstanceOf(VeniceE2EEError);
		}
		await expect(fetch(CHAT, chat({ model: "e2ee-other" }))).rejects.toBeInstanceOf(VeniceE2EEError);
		await expect(fetch(CHAT, { ...chat(), method: "GET" })).rejects.toBeInstanceOf(VeniceE2EEError);
		const image = { type: "image_url", image_url: { url: "data:image/png;base64,AAAA" } };
		await expect(fetch(CHAT, chat({ messages: [{ role: "user", content: [image] }] }))).rejects.toThrow("only text");
	});

	it("cancels delivery while a worker stream is awaiting its authenticated end", async () => {
		const enclave = worker();
		const abort = new AbortController();
		const fetch = wrapSealedFetch(async (_, init) => {
			const reply = enclave.open(init!);
			const text = reply.event({ choices: [{ delta: { content: "partial reply" } }] });
			return new Response(new ReadableStream<Uint8Array>({
				start(controller) {
					controller.enqueue(Buffer.from(text));
				},
			}), { headers: SSE });
		}, MODEL, async () => enclave.key);
		const response = await fetch(CHAT, { ...chat(), signal: abort.signal });
		const reader = response.body!.getReader();
		expect(new TextDecoder().decode((await reader.read()).value)).toContain("partial reply");
		const next = reader.read();
		abort.abort(new Error("cancelled turn"));
		await expect(next).rejects.toThrow("cancelled turn");
	});

	it("aborts a pending shared-key wait without dispatching a completion", async () => {
		const abort = new AbortController();
		const key = Promise.withResolvers<SealedKey>();
		let dispatched = false;
		const fetch = wrapSealedFetch(async () => {
			dispatched = true;
			return Response.json({});
		}, MODEL, () => key.promise);
		const response = fetch(CHAT, { ...chat(), signal: abort.signal });
		abort.abort(new Error("cancelled turn"));
		await expect(response).rejects.toThrow("cancelled turn");
		key.resolve(worker().key);
		expect(dispatched).toBe(false);
	});
});
