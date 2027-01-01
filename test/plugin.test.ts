import { afterEach, describe, expect, it } from "bun:test";
import type { AssistantMessage, AssistantMessageEventStream, Context, Model, SimpleStreamOptions } from "@oh-my-pi/pi-ai";
import { getBundledModel } from "@oh-my-pi/pi-catalog/models";
import type { ExtensionAPI } from "@oh-my-pi/pi-coding-agent";
import { resetVeniceE2EEForTesting } from "../src/e2ee";
import veniceE2EE from "../src/index";
import { Enclave, sse, veniceApi } from "./venice-fake";

type ProviderStream = (
	model: Model,
	context: Context,
	options?: SimpleStreamOptions,
) => AssistantMessageEventStream;

/** Loads the plugin against a stub host and returns the Venice `stream` override it registered. */
function registeredStream(): ProviderStream {
	let stream: ProviderStream | undefined;
	const host = {
		registerProvider(name: string, config: { stream?: ProviderStream }) {
			if (name === "venice") stream = config.stream;
		},
	};
	// The plugin only calls `registerProvider`; the stub stands in for the rest of the host API.
	veniceE2EE(host as unknown as ExtensionAPI);
	if (!stream) throw new Error("plugin registered no Venice stream override");
	return stream;
}

const READ_TOOL = {
	name: "read",
	description: "Read a file",
	parameters: { type: "object", properties: { path: { type: "string" } }, required: ["path"] },
};

function context(): Context {
	return {
		systemPrompt: ["You are a coding agent. SYSTEM-SECRET"],
		messages: [{ role: "user", content: "Open USER-SECRET.txt", timestamp: 0 }],
		tools: [READ_TOOL],
	} as Context;
}

async function finalMessage(stream: AssistantMessageEventStream): Promise<AssistantMessage> {
	return stream.result();
}

afterEach(() => {
	resetVeniceE2EEForTesting();
});

describe("venice-e2ee plugin", () => {
	it("moves tools into the encrypted messages and turns the model's text call back into a tool call", async () => {
		const enclave = new Enclave();
		const api = veniceApi(enclave, {
			reply: async call => {
				const clientKey = call.headers.get("x-venice-tee-client-pub-key") ?? "";
				const text = 'Reading it.\n<invoke name="read"><parameter name="path">USER-SECRET.txt</parameter></invoke>';
				return sse([
					{ choices: [{ delta: { content: await enclave.seal(text, clientKey) } }] },
					{ choices: [{ delta: {}, finish_reason: "stop" }] },
				]);
			},
		});
		const stream = registeredStream();
		const model = getBundledModel("venice", "e2ee-glm-5-3-flash");

		const message = await finalMessage(stream(model, context(), { apiKey: "test-key", fetch: api.fetch }));

		expect(message.content.filter(block => block.type === "toolCall")).toMatchObject([
			{ name: "read", arguments: { path: "USER-SECRET.txt" } },
		]);
		expect(message.stopReason).toBe("toolUse");

		expect(api.chats).toHaveLength(1);
		const sent = api.chats[0]!;
		expect(sent.rawBody).not.toContain("SECRET");
		expect(Object.keys(sent.body)).not.toContain("tools");
		expect(Object.keys(sent.body)).not.toContain("tool_choice");
		const messages = sent.body.messages as { role: string; content: string }[];
		const system = await enclave.open(messages[0]!.content);
		// The tool catalog travels inside the encrypted system message.
		expect(system).toContain("SYSTEM-SECRET");
		expect(system).toContain('"name":"read"');
		expect(await enclave.open(messages.at(-1)!.content)).toBe("Open USER-SECRET.txt");
	});

	it("sends earlier native tool calls and results as encrypted message text", async () => {
		const enclave = new Enclave();
		const api = veniceApi(enclave);
		const stream = registeredStream();
		const model = getBundledModel("venice", "e2ee-glm-5-3-flash");
		const history = context();
		history.messages = [
			...history.messages,
			{
				role: "assistant",
				content: [{ type: "toolCall", id: "call_1", name: "read", arguments: { path: "USER-SECRET.txt" } }],
				api: model.api,
				provider: model.provider,
				model: model.id,
				usage: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, totalTokens: 0, cost: { input: 0, output: 0, cacheRead: 0, cacheWrite: 0, total: 0 } },
				stopReason: "toolUse",
				timestamp: 1,
			},
			{
				role: "toolResult",
				toolCallId: "call_1",
				toolName: "read",
				content: [{ type: "text", text: "FILE-CONTENT-SECRET" }],
				isError: false,
				timestamp: 2,
			},
		] as Context["messages"];

		await finalMessage(stream(model, history, { apiKey: "test-key", fetch: api.fetch }));

		const sent = api.chats[0]!;
		expect(sent.rawBody).not.toContain("SECRET");
		const messages = sent.body.messages as { role: string; content: string }[];
		expect(messages.map(message => message.role)).toEqual(["system", "user", "assistant", "user"]);
		expect(await enclave.open(messages[2]!.content)).toContain('<invoke name="read">');
		expect(await enclave.open(messages[3]!.content)).toContain("FILE-CONTENT-SECRET");
	});

	it("offers only the tools the caller's toolChoice allows", async () => {
		const enclave = new Enclave();
		const invoke = '<invoke name="read"><parameter name="path">a.txt</parameter></invoke>';
		const api = veniceApi(enclave, {
			reply: async call => {
				const clientKey = call.headers.get("x-venice-tee-client-pub-key") ?? "";
				return sse([
					{ choices: [{ delta: { content: await enclave.seal(invoke, clientKey) } }] },
					{ choices: [{ delta: {}, finish_reason: "stop" }] },
				]);
			},
		});
		const stream = registeredStream();
		const model = getBundledModel("venice", "e2ee-glm-5-3-flash");
		const twoTools = context();
		twoTools.tools = [READ_TOOL, { ...READ_TOOL, name: "write", description: "Write a file" }] as Context["tools"];
		const systemSent = async (index: number): Promise<string> => {
			const messages = api.chats[index]!.body.messages as { content: string }[];
			return enclave.open(messages[0]!.content);
		};

		// "none": no catalog is sent, and call-shaped text in the reply stays text.
		const none = { apiKey: "test-key", fetch: api.fetch, toolChoice: "none" } as SimpleStreamOptions;
		const refused = await finalMessage(stream(model, twoTools, none));
		expect(refused.content.filter(block => block.type === "toolCall")).toEqual([]);
		expect(await systemSent(0)).not.toContain('"name":"read"');

		// A named tool: only that tool is in the catalog.
		const named = { apiKey: "test-key", fetch: api.fetch, toolChoice: { type: "function", name: "read" } } as SimpleStreamOptions;
		const called = await finalMessage(stream(model, twoTools, named));
		expect(called.content.filter(block => block.type === "toolCall")).toMatchObject([{ name: "read" }]);
		expect(await systemSent(1)).toContain('"name":"read"');
		expect(await systemSent(1)).not.toContain('"name":"write"');
	});

	it("prefers the sealed protocol for the wire alias and never downgrades after failed attestation", async () => {
		const model = { ...getBundledModel("venice", "llama-3.3-70b"), requestModelId: "e2ee-example" };
		const calls: string[] = [];
		const stream = registeredStream();
		const base = async (input: string | URL | Request, init?: RequestInit) => {
			const url = new URL(String(input));
			calls.push(url.pathname);
			expect(init?.body).toBeUndefined();
			expect(new Headers(init?.headers).has("authorization")).toBe(false);
			if (url.pathname.endsWith("/models")) {
				return Response.json({ data: [
					{ id: "e2ee-example", model_spec: { capabilities: { e2eeProtocols: ["v1", "near-v4"] } } },
				] });
			}
			return Response.json({ verified: false }, { status: 502 });
		};
		const result = await stream(model, context(), { apiKey: "test-key", fetch: base, maxHttpAttempts: 1 }).result();
		expect(result.stopReason).toBe("error");
		expect(calls).toEqual(["/api/v1/models", "/api/v1/tee/attestation/near/4"]);
	});

	it("refuses an unknown protocol and shares one public discovery request across concurrent turns", async () => {
		const stream = registeredStream();
		const model = getBundledModel("venice", "e2ee-glm-5-3-flash");
		const calls: string[] = [];
		const base = async (input: string | URL | Request) => {
			calls.push(String(input));
			return Response.json({ data: [
				{ id: model.id, model_spec: { capabilities: { e2eeProtocols: ["unknown"] } } },
			] });
		};
		const turns = [1, 2].map(() => stream(model, context(), { apiKey: "test-key", fetch: base }).result());
		for (const turn of turns) await expect(turn).rejects.toThrow("no supported E2EE protocol");
		expect(calls).toEqual(["https://api.venice.ai/api/v1/models"]);
	});

	it("does not let a cancelled turn abort a shared lookup or send a late chat", async () => {
		const stream = registeredStream();
		const model = getBundledModel("venice", "e2ee-glm-5-3-flash");
		const enclave = new Enclave();
		const api = veniceApi(enclave, {
			reply: async call => {
				const content = await enclave.seal("ok", call.headers.get("x-venice-tee-client-pub-key")!);
				return sse([{ choices: [{ delta: { content }, finish_reason: "stop" }] }]);
			},
		});
		const gate = Promise.withResolvers<void>();
		const base = async (input: string | URL | Request, init?: RequestInit) => {
			await gate.promise;
			return api.fetch(input, init);
		};
		const ctrl = new AbortController();
		const first = stream(model, context(), { apiKey: "test-key", fetch: base, signal: ctrl.signal });
		const second = stream(model, context(), { apiKey: "test-key", fetch: base });
		ctrl.abort(new Error("cancelled"));
		await expect(first.result()).rejects.toThrow("cancelled");
		gate.resolve();
		expect((await second.result()).stopReason).toBe("stop");
		expect(api.chats).toHaveLength(1);
	});

	it("leaves other Venice models on omp's own transport, with native tools and no encryption", async () => {
		const api = veniceApi(new Enclave());
		const stream = registeredStream();
		const model = getBundledModel("venice", "llama-3.3-70b");

		await finalMessage(stream(model, context(), { apiKey: "test-key", fetch: api.fetch }));

		expect(api.attestations).toBe(0);
		const sent = api.chats[0]!;
		expect(sent.headers.has("x-venice-tee-client-pub-key")).toBe(false);
		expect((sent.body.tools as { function: { name: string } }[]).map(tool => tool.function.name)).toEqual(["read"]);
		expect(sent.rawBody).toContain("USER-SECRET.txt");
	});
});
