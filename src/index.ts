import { createAssistantMessageEventStream, type Api, type Context, type Model, type ToolChoice } from "@oh-my-pi/pi-ai";
import { encodeInbandToolHistory, wrapInbandToolStream } from "@oh-my-pi/pi-ai/dialect";
import { streamOpenAICompletions } from "@oh-my-pi/pi-ai/providers/openai-completions";
import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";
import { wrapFetchForVeniceE2EE } from "./e2ee";
import { createProtocolResolver } from "./protocol";
import { renderToolPrompt } from "./tool-prompt";

/** Venice serves its enclave-hosted, end-to-end encryptable models under this id prefix. */
const E2EE_MODEL_PREFIX = "e2ee-";

/**
 * In-band tool format for legacy v1 models. Native `tools` and structured tool
 * calls travel outside the encryption, so the tool catalog, calls and results
 * are written into the (encrypted) message text instead, and calls are parsed
 * back out of the reply with omp's generic XML scanner. A model family's own
 * format is not used: the enclaves consume family-native tool markup and the
 * reply arrives empty.
 */
const TOOL_DIALECT = "xml";

function isChatCompletionsModel(model: Model<Api>): model is Model<"openai-completions"> {
	return model.api === "openai-completions";
}

type Tools = NonNullable<Context["tools"]>;

/**
 * The tools the caller's `toolChoice` leaves callable. `"none"` offers none and
 * a named choice offers that tool only. `"any"` and `"required"` cannot be
 * enforced on a text reply; the model is offered every tool and may still
 * answer in prose.
 */
function offeredTools(tools: Tools, choice: ToolChoice | undefined): Tools {
	if (choice === "none") return [];
	if (typeof choice !== "object" || choice.type === "computer") return tools;
	const name = "function" in choice ? choice.function.name : choice.name;
	return tools.filter(tool => tool.name === name);
}

/** The provider hook is typed with the options every api shares; Chat Completions adds `toolChoice`. */
function toolChoiceOf(options: object | undefined): ToolChoice | undefined {
	if (!options || !("toolChoice" in options)) return undefined;
	// The host maps options for the model's api before calling the hook, so this is its `ToolChoice`.
	const choice = options.toolChoice as ToolChoice | undefined;
	return choice;
}

/**
 * Takes over Venice's request path: `e2ee-*` models are encrypted end to end,
 * every other Venice model goes to omp's own transport unchanged.
 */
export default function veniceE2EE(pi: ExtensionAPI): void {
	const resolveProtocol = createProtocolResolver();
	pi.registerProvider("venice", {
		stream(model, context, options) {
			if (!isChatCompletionsModel(model)) {
				throw new Error(`venice-e2ee: unexpected Venice api "${model.api}"`);
			}
			// The id sent on the wire decides, so an alias of an encrypted model is encrypted too.
			const wireId = model.requestModelId ?? model.id;
			if (!wireId.startsWith(E2EE_MODEL_PREFIX)) return streamOpenAICompletions(model, context, options);

			// omp expects a synchronous stream, but protocol discovery decides whether
			// native tools can be used before the request is built.
			const output = createAssistantMessageEventStream();
			const base = options?.fetch ?? fetch;
			const abort = () => output.fail(options?.signal?.reason);
			const run = async () => {
				options?.signal?.throwIfAborted();
				const sealed = await resolveProtocol(base, model.baseUrl, wireId);
				options?.signal?.throwIfAborted();
				options?.signal?.removeEventListener("abort", abort);
				const reply = sealed
					? streamOpenAICompletions(model, context, { ...options, fetch: sealed })
					: streamV1(model, context, options);
				for await (const event of reply) output.push(event);
				output.end();
			};
			options?.signal?.addEventListener("abort", abort, { once: true });
			run().catch(error => {
				options?.signal?.removeEventListener("abort", abort);
				output.fail(error);
			});
			return output;
		},
	});
}

function streamV1(
	model: Model<"openai-completions">,
	context: Context,
	options: Parameters<typeof streamOpenAICompletions>[2],
) {
	const encrypted = {
		...options,
		toolChoice: undefined,
		fetch: wrapFetchForVeniceE2EE(options?.fetch ?? fetch),
	};
	const tools = context.tools ?? [];
	const messages = encodeInbandToolHistory(context.messages, TOOL_DIALECT, tools);
	const offered = offeredTools(tools, toolChoiceOf(options));
	if (offered.length === 0) {
		return streamOpenAICompletions(model, { ...context, messages, tools: undefined }, encrypted);
	}

	const inband: Context = {
		...context,
		systemPrompt: [...(context.systemPrompt ?? []), renderToolPrompt(offered)],
		messages,
		tools: undefined,
	};
	// A model that starts writing its own tool results is cut off there.
	const fabrication = new AbortController();
	const signal = options?.signal
		? AbortSignal.any([options.signal, fabrication.signal])
		: fabrication.signal;
	const reply = streamOpenAICompletions(model, inband, { ...encrypted, signal });
	return wrapInbandToolStream(reply, offered, TOOL_DIALECT, () => fabrication.abort());
}
