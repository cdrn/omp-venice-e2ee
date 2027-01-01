import { type FetchImpl, VeniceE2EEError } from "./e2ee";
import { attestV4 } from "./attest-v4";
import { type SealedKey, wrapSealedFetch } from "./sealed";

type Protocol = "near-v4" | "v1";
const TTL = 10 * 60_000;

/** Share in-flight public lookups without letting one cancelled turn abort other callers. */
function cache<T>() {
	const entries = new Map<string, { expires: number; value: Promise<T>; resolved?: T }>();
	return (id: string, load: () => Promise<T>, stale?: T): Promise<T> => {
		const now = Date.now();
		const current = entries.get(id);
		if (current && current.expires > now && (!stale || stale !== current.resolved)) return current.value;
		for (const [key, entry] of entries) if (entry.expires <= now) entries.delete(key);
		const entry = { expires: now + TTL, value: load(), resolved: undefined as T | undefined };
		entries.set(id, entry);
		entry.value.then(
			value => { entry.resolved = value; },
			() => { if (entries.get(id) === entry) entries.delete(id); },
		);
		return entry.value;
	};
}

async function catalog(base: FetchImpl, root: string): Promise<Map<string, Protocol>> {
	const response = await base(`${root}/models`, { redirect: "error", signal: AbortSignal.timeout(15_000) });
	if (!response.ok) throw new VeniceE2EEError(`model discovery failed with HTTP ${response.status}`);
	const { data } = await response.json() as {
		data: { id: string; model_spec?: { capabilities?: { e2eeProtocols?: unknown } } }[];
	};
	const protocols = new Map<string, Protocol>();
	for (const model of data) {
		const supported = model.model_spec?.capabilities?.e2eeProtocols;
		if (!Array.isArray(supported)) continue;
		if (supported.includes("near-v4")) protocols.set(model.id, "near-v4");
		else if (supported.includes("v1")) protocols.set(model.id, "v1");
	}
	return protocols;
}

/** Discovery and v4 attestation use public endpoints; neither receives the chat credentials. */
export function createProtocolResolver() {
	const catalogs = cache<Map<string, Protocol>>();
	const keys = cache<SealedKey>();
	return async (base: FetchImpl, baseUrl: string, model: string) => {
		const url = new URL(baseUrl);
		if (url.protocol !== "https:" || url.username || url.password || url.search || url.hash) {
			throw new VeniceE2EEError("model discovery requires a plain HTTPS base URL");
		}
		const root = url.href.replace(/\/+$/, "");
		const protocol = (await catalogs(root, () => catalog(base, root))).get(model);
		if (!protocol) throw new VeniceE2EEError(`no supported E2EE protocol advertised for ${model}`);
		if (protocol === "v1") return undefined;

		// Never retry with v1 if a sealed request or its attestation fails.
		return wrapSealedFetch(base, model, async (apiRoot, stale) => {
			if (apiRoot !== root) throw new VeniceE2EEError("chat endpoint differs from the attested API root");
			return keys(`${root}\0${model}`, () => attestV4(base, root, model, AbortSignal.timeout(60_000)), stale);
		});
	};
}
