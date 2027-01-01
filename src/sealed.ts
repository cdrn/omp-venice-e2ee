import { prepareE2eeV4Request } from "@nearai/inference-sdk/node";
import { type FetchImpl, VeniceE2EEError } from "./e2ee";

export type SealedKey = {
	upstreamModel: string;
	modelKey: { publicKey: string; signingAlgo: "ed25519" };
};

const CHAT_PATH = "/chat/completions";
const MODEL_ID = /^[A-Za-z0-9_.:/-]{1,128}$/;

type ChatParams = {
	model: string;
	messages: unknown;
	stream?: boolean;
	venice_parameters?: unknown;
};

/** Keep native tools, tool history, reasoning and OpenAI controls inside the sealed envelope. */
function chatParams(body: string, model: string): ChatParams {
	let params: ChatParams | null;
	try {
		params = JSON.parse(body);
	} catch {
		throw new VeniceE2EEError("request body is not JSON");
	}
	if (!params || !Array.isArray(params.messages) || params.model !== model || !MODEL_ID.test(model)) {
		throw new VeniceE2EEError("expected a Chat Completions request for the selected model");
	}
	if (params.stream !== undefined && typeof params.stream !== "boolean") {
		throw new VeniceE2EEError("expected a boolean stream flag");
	}
	for (const message of params.messages) {
		if (!message || typeof message !== "object" || Array.isArray(message)) {
			throw new VeniceE2EEError("invalid Chat Completions message");
		}
		const content = message.content;
		if (content == null || typeof content === "string") continue;
		if (!Array.isArray(content) || !content.every(part => part?.type === "text" && typeof part.text === "string")) {
			throw new VeniceE2EEError("only text content can be encrypted (images and files are not supported)");
		}
	}
	// Venice cannot apply its own extensions to a sealed request.
	delete params.venice_parameters;
	return params;
}

/** Aborting one turn stops waiting for a shared attestation without cancelling it for other turns. */
async function waitForKey(key: Promise<SealedKey>, signal?: AbortSignal | null): Promise<SealedKey> {
	if (!signal) return key;
	const aborted = Promise.withResolvers<never>();
	const abort = () => aborted.reject(signal.reason);
	signal.addEventListener("abort", abort, { once: true });
	try {
		if (signal.aborted) abort();
		return await Promise.race([key, aborted.promise]);
	} finally {
		signal.removeEventListener("abort", abort);
	}
}

/**
 * The SDK authenticates each event, but verifies encrypted_end and [DONE] only at EOF.
 * omp can stop reading as soon as it sees a finish reason and usage. Stream text and
 * reasoning immediately; release tools and the terminal tail only on a clean SDK EOF.
 */
function gateCompletion(body: ReadableStream<Uint8Array>, signal?: AbortSignal | null): ReadableStream<Uint8Array> {
	const decoder = new TextDecoder();
	const encoder = new TextEncoder();
	let pending = "";
	let tail = "";
	let done = false;
	return body.pipeThrough(
		new TransformStream<Uint8Array, Uint8Array>({
			transform(bytes, controller) {
				// The SDK emits normalized `data: ...\n\n` records, including multiline JSON.
				let wholeRecord = !pending;
				pending += decoder.decode(bytes, { stream: true });
				let end: number;
				while ((end = pending.indexOf("\n\n")) !== -1) {
					const record = pending.slice(0, end + 2);
					pending = pending.slice(end + 2);
					wholeRecord &&= !pending;
					if (done || !record.startsWith("data: ")) throw new VeniceE2EEError("unexpected sealed stream record");
					if (record === "data: [DONE]\n\n") {
						done = true;
						continue;
					}
					if (!tail) {
						const event = JSON.parse(record.slice(6, -2).replaceAll("\ndata: ", "\n"));
						const choice = event.choices?.[0];
						if (
							!choice?.finish_reason && !choice?.stop_reason && !choice?.native_finish_reason &&
							!choice?.delta?.tool_calls && !choice?.delta?.function_call
						) {
							controller.enqueue(wholeRecord ? bytes : encoder.encode(record));
							continue;
						}
					}
					tail += record;
				}
			},
			flush(controller) {
				if (!done || pending || decoder.decode()) throw new VeniceE2EEError("incomplete sealed stream");
				controller.enqueue(encoder.encode(`${tail}data: [DONE]\n\n`));
			},
		}),
		{ signal: signal ?? undefined },
	);
}

/** Seal each attempt independently. Only a specifically rejected stale key permits one re-attestation. */
export function wrapSealedFetch(
	base: FetchImpl,
	model: string,
	keyFor: (apiRoot: string, stale?: SealedKey) => Promise<SealedKey>,
): FetchImpl {
	const wrapped: FetchImpl = async (input, init) => {
		const signal = init?.signal;
		signal?.throwIfAborted();
		const url = typeof input === "string" || input instanceof URL ? URL.parse(input) : null;
		if (
			!url || url.protocol !== "https:" || url.href !== url.origin + url.pathname ||
			!url.pathname.endsWith(CHAT_PATH) || init?.method?.toUpperCase() !== "POST" || typeof init.body !== "string"
		) {
			throw new VeniceE2EEError("only plain HTTPS Chat Completions POST requests can be sealed");
		}
		const apiRoot = url.href.slice(0, -CHAT_PATH.length);
		if (apiRoot.endsWith("/")) throw new VeniceE2EEError("invalid Chat Completions path");
		const params = chatParams(init.body, model);
		const authorization = new Headers(init.headers).get("authorization");
		let key = await waitForKey(keyFor(apiRoot), signal);
		for (let attempt = 0; ; attempt++) {
			signal?.throwIfAborted();
			if (!MODEL_ID.test(key.upstreamModel)) throw new VeniceE2EEError("invalid upstream model");
			params.model = key.upstreamModel;
			const prepared = await prepareE2eeV4Request({
				endpointPath: "/v1/chat/completions",
				modelKey: key.modelKey,
				request: new Request(url, {
					method: "POST",
					headers: { "content-type": "application/json" },
					body: JSON.stringify(params),
					signal,
				}),
			});
			const sdkHeaders = prepared.request.headers;
			const headers = new Headers({
				"content-type": "application/json",
				accept: params.stream ? "text/event-stream" : "application/json",
				"x-venice-model-id": model,
				"x-venice-tee-e2ee-version": "near-v4",
				"x-venice-tee-signing-algo": sdkHeaders.get("x-signing-algo")!,
				"x-venice-tee-client-pub-key": sdkHeaders.get("x-client-pub-key")!,
				"x-venice-tee-model-pub-key": sdkHeaders.get("x-model-pub-key")!,
			});
			if (authorization !== null) headers.set("authorization", authorization);
			const body = await prepared.request.text();
			signal?.throwIfAborted();
			const response = await base(url.href, {
				method: "POST",
				headers,
				body,
				signal,
				redirect: "error",
				credentials: "omit",
			});
			signal?.throwIfAborted();
			if (attempt === 0 && response.status === 421) {
				const reason = await response.clone().json().catch(() => null) as { error?: { code?: unknown } } | null;
				signal?.throwIfAborted();
				if (reason?.error?.code === "e2ee_attestation_stale") {
					await response.body?.cancel();
					key = await waitForKey(keyFor(apiRoot, key), signal);
					continue;
				}
			}
			if (!response.ok) return response;
			const decrypted = await prepared.decryptResponse(response);
			if (!params.stream) return decrypted;
			if (!decrypted.body) throw new VeniceE2EEError("missing sealed stream");
			return new Response(gateCompletion(decrypted.body, signal), { status: decrypted.status, headers: decrypted.headers });
		}
	};
	if (base.preconnect) wrapped.preconnect = base.preconnect;
	return wrapped;
}
