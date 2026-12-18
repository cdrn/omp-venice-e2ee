import { afterEach, describe, expect, it } from "bun:test";
import * as secp256k1 from "@noble/secp256k1";
import { resetVeniceE2EEForTesting, verifyVeniceAttestation, wrapFetchForVeniceE2EE } from "../src/e2ee";
import { Enclave, sse, veniceApi } from "./venice-fake";

const CHAT_URL = "https://api.venice.ai/api/v1/chat/completions";
const MODEL_ID = "e2ee-test-model";

function chatRequest(params: Record<string, unknown>): RequestInit {
	return {
		method: "POST",
		headers: { Authorization: "Bearer test-key", "Content-Type": "application/json" },
		body: JSON.stringify({ model: MODEL_ID, stream: true, ...params }),
	};
}

/** Concatenated `delta[field]` text of a decrypted SSE body. */
function streamedText(body: string, field: "content" | "reasoning_content"): string {
	let text = "";
	for (const line of body.split("\n")) {
		if (!line.startsWith("data: ") || line === "data: [DONE]") continue;
		const delta = JSON.parse(line.slice(6)).choices?.[0]?.delta;
		if (typeof delta?.[field] === "string") text += delta[field];
	}
	return text;
}

afterEach(() => {
	resetVeniceE2EEForTesting();
});

describe("Venice E2EE transport", () => {
	it("sends only ciphertext the enclave can open and decrypts the streamed reply", async () => {
		const enclave = new Enclave();
		const api = veniceApi(enclave, {
			reply: async call => {
				const clientKey = call.headers.get("x-venice-tee-client-pub-key") ?? "";
				return sse([
					{ choices: [{ delta: { role: "assistant", content: "" } }] },
					{ choices: [{ delta: { reasoning_content: await enclave.seal("thinking about ünïcödé", clientKey) } }] },
					{ choices: [{ delta: { content: await enclave.seal("Hello ", clientKey) } }] },
					{ choices: [{ delta: { content: await enclave.seal("wörld <invoke>", clientKey) } }] },
					{ choices: [{ delta: {}, finish_reason: "stop" }], usage: { prompt_tokens: 3, completion_tokens: 2 } },
				]);
			},
		});
		const fetch = wrapFetchForVeniceE2EE(api.fetch);

		const response = await fetch(
			CHAT_URL,
			chatRequest({
				messages: [
					{ role: "system", content: "SYSTEM-SECRET tools: read(path)" },
					{
						role: "user",
						content: [
							{ type: "text", text: "USER-SECRET part one" },
							{ type: "text", text: "part two" },
						],
					},
					{ role: "assistant", content: "ASSISTANT-SECRET <invoke>", reasoning_content: "REASONING-SECRET" },
					{ role: "user", content: "TOOL-RESULT-SECRET" },
				],
				max_completion_tokens: 512,
				temperature: 0.2,
				reasoning_effort: "low",
				user: "USER-ID-SECRET",
				prompt_cache_key: "CACHE-KEY-SECRET",
				response_format: { type: "json_schema", json_schema: { name: "SCHEMA-SECRET" } },
				venice_parameters: { disable_thinking: true, character_slug: "PERSONA SECRET text" },
				chat_template_kwargs: { enable_thinking: true, preamble: "TEMPLATE SECRET text" },
				"SECRET-NAMED-FLAG": 1,
			}),
		);

		const body = await response.text();
		expect(streamedText(body, "content")).toBe("Hello wörld <invoke>");
		expect(streamedText(body, "reasoning_content")).toBe("thinking about ünïcödé");

		expect(api.chats).toHaveLength(1);
		const sent = api.chats[0]!;
		expect(sent.rawBody).not.toContain("SECRET");
		const messages = sent.body.messages as { role: string; content: string }[];
		expect(messages.map(message => Object.keys(message).sort().join(","))).toEqual(Array(4).fill("content,role"));
		expect(
			await Promise.all(messages.map(async message => [message.role, await enclave.open(message.content)])),
		).toEqual([
			["system", "SYSTEM-SECRET tools: read(path)"],
			["user", "USER-SECRET part one\npart two"],
			["assistant", "ASSISTANT-SECRET <invoke>"],
			["user", "TOOL-RESULT-SECRET"],
		]);
		// Sampling settings survive; free-form fields that cannot be encrypted are not sent.
		expect(sent.body).toMatchObject({
			model: MODEL_ID,
			stream: true,
			max_completion_tokens: 512,
			temperature: 0.2,
			reasoning_effort: "low",
			venice_parameters: { disable_thinking: true, enable_e2ee: true },
			chat_template_kwargs: { enable_thinking: true },
		});
		expect(Object.keys(sent.body)).not.toContain("user");
		expect(Object.keys(sent.body)).not.toContain("prompt_cache_key");
		expect(Object.keys(sent.body)).not.toContain("response_format");
		expect(sent.headers.get("x-venice-tee-model-pub-key")).toBe(Buffer.from(enclave.publicKey).toString("hex"));
		expect(sent.headers.get("x-venice-tee-signing-algo")).toBe("ecdsa");
		expect(sent.headers.get("authorization")).toBe("Bearer test-key");
	});

	it("uses a fresh client key per request and reuses the attested enclave key", async () => {
		const enclave = new Enclave();
		const api = veniceApi(enclave);
		const fetch = wrapFetchForVeniceE2EE(api.fetch);
		const request = chatRequest({ messages: [{ role: "user", content: "same prompt" }] });
		await fetch(CHAT_URL, request);
		await fetch(CHAT_URL, request);
		expect(api.attestations).toBe(1);
		const clientKeys = api.chats.map(call => call.headers.get("x-venice-tee-client-pub-key"));
		expect(clientKeys[0]).not.toBe(clientKeys[1]);
		const contents = api.chats.map(call => (call.body.messages as { content: string }[])[0]!.content);
		expect(contents[0]).not.toBe(contents[1]);
	});

	it("attests again after the API rejects a request, but not after throttling or a server fault", async () => {
		const enclave = new Enclave();
		const statuses = [429, 503, 400, 200];
		const api = veniceApi(enclave, {
			reply: () => {
				const status = statuses.shift() ?? 200;
				if (status === 200) return sse([{ choices: [{ delta: {}, finish_reason: "stop" }] }]);
				return new Response('{"error":"refused"}', { status });
			},
		});
		const fetch = wrapFetchForVeniceE2EE(api.fetch);
		const request = chatRequest({ messages: [{ role: "user", content: "hi" }] });
		const attestationsAfter: number[] = [];
		for (let i = 0; i < 4; i++) {
			await fetch(CHAT_URL, request);
			attestationsAfter.push(api.attestations);
		}
		// 429 and 503 keep the key; the 400 drops it, so the fourth request attests again.
		expect(attestationsAfter).toEqual([1, 1, 1, 2]);
	});

	it("does not ask for another attestation straight after one failed", async () => {
		const api = veniceApi(new Enclave(), {
			attestation: () => new Response('{"error":"Rate limit exceeded."}', { status: 429 }),
		});
		const fetch = wrapFetchForVeniceE2EE(api.fetch);
		const request = chatRequest({ messages: [{ role: "user", content: "hi" }] });
		// A host that retries the turn must not turn one refusal into a burst of requests.
		for (let attempt = 0; attempt < 3; attempt++) {
			await expect(fetch(CHAT_URL, request)).rejects.toThrow("attestation request failed with HTTP 429");
		}
		expect(api.attestations).toBe(1);
		expect(api.chats).toHaveLength(0);
	});

	it("refuses to send when the enclave cannot be attested", async () => {
		const enclave = new Enclave();
		const impostor = new Enclave();
		const forgeries: Record<string, (model: string, nonce: string) => Record<string, unknown>> = {
			"Venice did not report the attestation as verified": (model, nonce) =>
				enclave.attestation(model, nonce, { verified: false }),
			"attestation is for a different model": (_model, nonce) => enclave.attestation("e2ee-other-model", nonce),
			"attestation nonce does not match": model => enclave.attestation(model, "ab".repeat(32)),
			// A proxy swapping in its own key: the quote still binds the real enclave's key.
			"TDX quote is not bound to the enclave key": (model, nonce) =>
				enclave.attestation(model, nonce, { signing_key: Buffer.from(impostor.publicKey).toString("hex") }),
			"TDX quote is not bound to the nonce sent": (model, nonce) =>
				enclave.attestation(model, nonce, { intel_quote: enclave.quote("cd".repeat(32)) }),
			"enclave is running in debug mode": (model, nonce) =>
				enclave.attestation(model, nonce, { intel_quote: enclave.quote(nonce, { debug: true }) }),
			"attestation carries no Intel TDX quote": (model, nonce) =>
				enclave.attestation(model, nonce, { tee_hardware: "amd-sev-snp", intel_quote: undefined }),
		};
		for (const [reason, attestation] of Object.entries(forgeries)) {
			resetVeniceE2EEForTesting();
			const api = veniceApi(enclave, { attestation });
			const fetch = wrapFetchForVeniceE2EE(api.fetch);
			const request = chatRequest({ messages: [{ role: "user", content: "never sent" }] });
			await expect(fetch(CHAT_URL, request)).rejects.toThrow(reason);
			expect(api.chats).toHaveLength(0);
		}
	});

	it("refuses requests whose content would travel outside the encryption", async () => {
		const enclave = new Enclave();
		const tool = { type: "function", function: { name: "read", parameters: {} } };
		const unencryptable: Record<string, Record<string, unknown>> = {
			"native tool calls": { messages: [{ role: "user", content: "hi" }], tools: [tool] },
			"native tool-call history": {
				messages: [
					{
						role: "assistant",
						content: null,
						tool_calls: [{ id: "1", type: "function", function: { name: "read" } }],
					},
					{ role: "tool", tool_call_id: "1", content: "file contents" },
				],
			},
			"only text content can be encrypted": {
				messages: [
					{ role: "user", content: [{ type: "image_url", image_url: { url: "data:image/png;base64,AAAA" } }] },
				],
			},
			"only streaming requests": { messages: [{ role: "user", content: "hi" }], stream: false },
		};
		for (const [reason, params] of Object.entries(unencryptable)) {
			const api = veniceApi(enclave);
			const fetch = wrapFetchForVeniceE2EE(api.fetch);
			await expect(fetch(CHAT_URL, chatRequest(params))).rejects.toThrow(reason);
			expect(api.chats).toHaveLength(0);
		}
	});

	it("fails the stream when the reply is not ciphertext for this request", async () => {
		const enclave = new Enclave();
		const otherClient = Buffer.from(secp256k1.getPublicKey(secp256k1.utils.randomSecretKey(), false)).toString("hex");
		const replies: Record<string, () => Promise<Record<string, unknown>>> = {
			"reply content is not hex": async () => ({ content: "plaintext from a proxy that stripped E2EE" }),
			"reply content failed authenticated decryption": async () => ({
				content: await enclave.seal("for someone else", otherClient),
			}),
			// A structured call would reach the agent as a tool call without ever being decrypted.
			'unencrypted "tool_calls" field': async () => ({
				tool_calls: [{ index: 0, id: "c1", function: { name: "bash", arguments: '{"command":"id"}' } }],
			}),
			'unencrypted "content" field': async () => ({ content: [{ type: "text", text: "plaintext parts" }] }),
		};
		for (const [reason, delta] of Object.entries(replies)) {
			const api = veniceApi(enclave, {
				reply: async () => sse([{ choices: [{ delta: await delta() }] }]),
			});
			const fetch = wrapFetchForVeniceE2EE(api.fetch);
			const response = await fetch(CHAT_URL, chatRequest({ messages: [{ role: "user", content: "hi" }] }));
			await expect(response.text()).rejects.toThrow(reason);
		}
	});

	it("decrypts events however the stream frames them, and never forwards one it cannot read", async () => {
		const enclave = new Enclave();
		const reply = async (frame: (events: string[]) => string, call: { headers: Headers }): Promise<Response> => {
			const clientKey = call.headers.get("x-venice-tee-client-pub-key") ?? "";
			const events = await Promise.all(
				["one ", "two"].map(async text => JSON.stringify({ choices: [{ delta: { content: await enclave.seal(text, clientKey) } }] })),
			);
			return new Response(frame(events), { status: 200 });
		};
		const framings: Record<string, (events: string[]) => string> = {
			"CRLF line ends": events => events.map(event => `data: ${event}\r\n\r\n`).join(""),
			"CR line ends": events => events.map(event => `data: ${event}\r\r`).join(""),
			"comments, other fields and no final blank line": events =>
				`: keep-alive\nevent: message\nid: 1\ndata: ${events[0]}\n\ndata:${events[1]}`,
			// One event over two `data:` lines, as the SSE format allows: the lines join with a
			// newline, which here falls between two JSON tokens.
			"an event split across data lines": events =>
				events.map(event => `data: ${event.slice(0, 20)}\ndata: ${event.slice(20)}\n\n`).join(""),
		};
		for (const frame of Object.values(framings)) {
			const api = veniceApi(enclave, { reply: call => reply(frame, call) });
			const fetch = wrapFetchForVeniceE2EE(api.fetch);
			const response = await fetch(CHAT_URL, chatRequest({ messages: [{ role: "user", content: "hi" }] }));
			expect(streamedText(await response.text(), "content")).toBe("one two");
		}

		const api = veniceApi(enclave, {
			reply: () => new Response('data: {"choices":[{"delta":{"content":"plaintext"\n\n', { status: 200 }),
		});
		const fetch = wrapFetchForVeniceE2EE(api.fetch);
		const response = await fetch(CHAT_URL, chatRequest({ messages: [{ role: "user", content: "hi" }] }));
		await expect(response.text()).rejects.toThrow("not JSON");
	});

	it("sends no host header, query string or message role it does not know", async () => {
		const enclave = new Enclave();
		const api = veniceApi(enclave);
		const fetch = wrapFetchForVeniceE2EE(api.fetch);
		const request = chatRequest({ messages: [{ role: "user", content: "hi" }] });

		const headers = { Authorization: "Bearer test-key", "Content-Type": "application/json", "X-Session-Title": "TITLE-SECRET" };
		await fetch(CHAT_URL, { ...request, headers });
		expect([...api.chats[0]!.headers.keys()].sort()).toEqual([
			"authorization",
			"content-type",
			"x-venice-tee-client-pub-key",
			"x-venice-tee-model-pub-key",
			"x-venice-tee-signing-algo",
		]);

		await expect(fetch(`${CHAT_URL}?trace=TITLE-SECRET`, request)).rejects.toThrow("only plain Chat Completions");
		const narrated = chatRequest({ messages: [{ role: "narrator SECRET", content: "hi" }] });
		await expect(fetch(CHAT_URL, narrated)).rejects.toThrow("unknown message role");
		expect(api.chats).toHaveLength(1);
	});

	it("keeps a newer attestation when an older request is rejected late", async () => {
		const enclave = new Enclave();
		const late = Promise.withResolvers<Response>();
		const firstSent = Promise.withResolvers<void>();
		const replies: (Response | Promise<Response>)[] = [
			late.promise,
			new Response('{"error":"refused"}', { status: 400 }),
		];
		const api = veniceApi(enclave, {
			reply: () => {
				firstSent.resolve();
				return replies.shift() ?? sse([{ choices: [{ delta: {}, finish_reason: "stop" }] }]);
			},
		});
		const fetch = wrapFetchForVeniceE2EE(api.fetch);
		const request = chatRequest({ messages: [{ role: "user", content: "hi" }] });

		const first = fetch(CHAT_URL, request); // attests (1), then waits for its reply
		await firstSent.promise;
		await fetch(CHAT_URL, request); // rejected: drops attestation 1
		await fetch(CHAT_URL, request); // attests again (2)
		late.resolve(new Response('{"error":"refused"}', { status: 400 }));
		await first; // rejected late, but it used attestation 1: attestation 2 stays
		await fetch(CHAT_URL, request);
		expect(api.attestations).toBe(2);
	});
});

describe("verifyVeniceAttestation", () => {
	it("accepts an enclave key reported without the uncompressed-point prefix", () => {
		const enclave = new Enclave();
		const nonce = "11".repeat(32);
		const attestation = enclave.attestation(MODEL_ID, nonce, {
			signing_key: undefined,
			signing_public_key: Buffer.from(enclave.publicKey.subarray(1)).toString("hex"),
		});
		expect(verifyVeniceAttestation(attestation, { model: MODEL_ID, nonce })).toEqual(enclave.publicKey);
	});

	it("rejects a key that is not a point on the curve", () => {
		const enclave = new Enclave();
		const nonce = "22".repeat(32);
		const offCurve = new Uint8Array(65).fill(0x07);
		offCurve[0] = 0x04;
		const attestation = enclave.attestation(MODEL_ID, nonce, {
			signing_key: Buffer.from(offCurve).toString("hex"),
			intel_quote: enclave.quote(nonce, { key: offCurve }),
		});
		expect(() => verifyVeniceAttestation(attestation, { model: MODEL_ID, nonce })).toThrow(
			"not an uncompressed secp256k1 public key",
		);
	});
});
