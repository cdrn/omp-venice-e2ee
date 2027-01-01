import { describe, expect, it, spyOn } from "bun:test";
import { createHash } from "node:crypto";
import * as sdk from "@nearai/inference-sdk/node";
import { attestV4 } from "../src/attest-v4";
import { type FetchImpl, VeniceE2EEError } from "../src/e2ee";

const ROOT = "https://api.venice.ai/api/v1";
const MODEL = "e2ee-test";
const UPSTREAM = "provider/Test-Model";
const WORKER_KEY = "22".repeat(32);
const OTHER_KEY = "33".repeat(32);
const TCB = { app_compose: "{}" };
const EVENT_LOG = [{ imr: 3, digest: "00".repeat(48) }];

interface Changes {
	envelope?: Record<string, unknown>;
	gateway?: Record<string, unknown>;
	secondWorker?: Record<string, unknown>;
}

function report(nonce: string, change: Changes = {}) {
	function evidence(address: string) {
		return {
			signing_algo: "ed25519",
			signing_address: address,
			request_nonce: nonce,
			intel_quote: JSON.stringify({ data: address + nonce, status: "UpToDate" }),
			info: { tcb_info: TCB },
			event_log: EVENT_LOG,
		};
	}
	function worker(address: string) {
		return {
			...evidence(address),
			model_name: UPSTREAM,
			signing_public_key: address,
			nvidia_payload: JSON.stringify({ nonce, valid: true }),
		};
	}
	const gateway = "11".repeat(32);
	const first = worker(WORKER_KEY);
	return {
		...first,
		verified: true,
		protocol: "near-v4",
		model: MODEL,
		upstream_model: UPSTREAM,
		nonce,
		gateway_attestation: {
			...evidence(gateway),
			report_data: gateway + nonce,
			info: { tcb_info: JSON.stringify(TCB) },
			event_log: JSON.stringify(EVENT_LOG),
			...change.gateway,
		},
		model_attestations: [first, { ...worker(OTHER_KEY), ...change.secondWorker }],
		...change.envelope,
	};
}

// Substitute only the external hardware services. The SDK still enforces
// nonce, key and measurement binding, replays RTMR3 and applies the TCB policy.
function tdxQuote(quote: string): sdk.TdxQuoteVerificationResult {
	const { data, status } = JSON.parse(quote);
	return {
		tcbStatus: status,
		advisoryIds: [],
		debugEnabled: false,
		reportData: Buffer.from(data, "hex"),
		mrConfigId: Buffer.concat([Buffer.of(1), createHash("sha256").update(TCB.app_compose).digest(), Buffer.alloc(15)]),
		rtMr3: createHash("sha384").update(Buffer.alloc(96)).digest(),
	};
}

async function offline(change: Changes | ((nonce: string) => Changes) = {}) {
	const { verifyGatewayAttestation, verifyModelAttestation } = sdk;
	using gateway = spyOn(sdk, "verifyGatewayAttestation").mockImplementation(options =>
		verifyGatewayAttestation({ ...options, verifiers: { tdxQuote } }),
	);
	using model = spyOn(sdk, "verifyModelAttestation").mockImplementation(options =>
		verifyModelAttestation({
			...options,
			verifiers: {
				tdxQuote,
				gpuEvidence(payload) {
					if (!JSON.parse(payload).valid) throw new Error("rejected GPU evidence");
				},
			},
		}),
	);
	const base: FetchImpl = async input => {
		const nonce = new URL(String(input)).searchParams.get("nonce")!;
		return Response.json(report(nonce, typeof change === "function" ? change(nonce) : change));
	};
	return await attestV4(base, ROOT, MODEL, new AbortController().signal);
}

describe("near-v4 attestation", () => {
	it("requests a fresh Ed25519 challenge without credentials or redirects", async () => {
		const nonces = new Set<string>();
		const signal = new AbortController().signal;
		const base: FetchImpl = async (input, init) => {
			const url = new URL(String(input));
			expect(url.origin + url.pathname).toBe(`${ROOT}/tee/attestation/near/4`);
			expect(url.searchParams.get("model")).toBe(MODEL);
			expect(url.searchParams.get("signing_algo")).toBe("ed25519");
			const nonce = url.searchParams.get("nonce")!;
			expect(nonce).toMatch(/^[0-9a-f]{64}$/);
			nonces.add(nonce);
			expect(new Headers(init?.headers).has("authorization")).toBe(false);
			expect(init?.redirect).toBe("error");
			expect(init?.signal).toBe(signal);
			return new Response("untrusted body", { status: 502 });
		};
		for (let i = 0; i < 2; i++) await expect(attestV4(base, ROOT, MODEL, signal)).rejects.toThrow(/HTTP 502$/);
		expect(nonces.size).toBe(2);
	});

	it("returns the first verified worker key and upstream model", async () => {
		await expect(offline()).resolves.toEqual({
			upstreamModel: UPSTREAM,
			modelKey: { publicKey: WORKER_KEY, signingAlgo: "ed25519" },
		});
	});

	it("rejects inconsistent or incomplete reports even when Venice reports success", async () => {
		for (const change of [
			{ verified: false },
			{ protocol: "v1" },
			{ nonce: "00".repeat(32) },
			{ model: "e2ee-other" },
			{ upstream_model: "provider/Other", model_name: "provider/Other" },
			{ signing_algo: "ecdsa" },
			{ signing_public_key: OTHER_KEY },
			{ gateway_attestation: undefined },
			{ model_attestations: [] },
		]) {
			await expect(offline({ envelope: change })).rejects.toThrow(VeniceE2EEError);
		}
	});

	it("requires a current, correctly bound gateway quote", async () => {
		const stale = offline(nonce => ({
			gateway: { intel_quote: JSON.stringify({ data: "11".repeat(32) + nonce, status: "OutOfDate" }) },
		}));
		await expect(stale).rejects.toThrow("policy.tcb_status_not_allowed");
		await expect(offline({ gateway: { signing_address: OTHER_KEY } })).rejects.toThrow("binding.report_data_mismatch");
	});

	it("rejects the entire batch if any worker fails key, CPU or GPU verification", async () => {
		for (const change of [
			{ signing_algo: "ecdsa" },
			{ signing_public_key: WORKER_KEY },
			{ signing_public_key: undefined },
			{ intel_quote: JSON.stringify({ data: "00".repeat(64), status: "UpToDate" }) },
			{ nvidia_payload: undefined },
			{ nvidia_payload: JSON.stringify({ nonce: "00".repeat(32), valid: true }) },
		]) {
			await expect(offline({ secondWorker: change })).rejects.toThrow(VeniceE2EEError);
		}
		const stale = offline(nonce => ({
			secondWorker: { intel_quote: JSON.stringify({ data: OTHER_KEY + nonce, status: "OutOfDate" }) },
		}));
		await expect(stale).rejects.toThrow("policy.tcb_status_not_allowed");
		const failedGpu = offline(nonce => ({
			secondWorker: { nvidia_payload: JSON.stringify({ nonce, valid: false }) },
		}));
		await expect(failedGpu).rejects.toThrow("gpu.attestation_rejected");
	});

	it("checks supplied Compose Manager evidence against the challenge", async () => {
		const replay = offline({
			secondWorker: {
				compose_manager_attestation: {
					actions: [],
					actions_hash: OTHER_KEY,
					nonce: "00".repeat(32),
					quote: "replayed",
					event_log: EVENT_LOG,
				},
			},
		});
		await expect(replay).rejects.toThrow("binding.nonce_mismatch");
	});

	it("stops waiting if the signal aborts during hardware verification", async () => {
		const controller = new AbortController();
		const pending = Promise.withResolvers<never>();
		using gateway = spyOn(sdk, "verifyGatewayAttestation").mockImplementation(() => {
			controller.abort(new Error("verification cancelled"));
			return pending.promise;
		});
		const base: FetchImpl = async input => Response.json(report(new URL(String(input)).searchParams.get("nonce")!));
		try {
			await expect(attestV4(base, ROOT, MODEL, controller.signal)).rejects.toThrow("verification cancelled");
		} finally {
			pending.reject(new Error("late verifier failure"));
		}
	});

	it("does not expose external errors or response data", async () => {
		const signal = new AbortController().signal;
		const base: FetchImpl = async () => {
			throw new Error("local data");
		};
		await expect(attestV4(base, ROOT, MODEL, signal)).rejects.toThrow(/near-v4 attestation failed$/);
		await expect(attestV4(async () => new Response("secret"), ROOT, MODEL, signal)).rejects.toThrow(/attestation JSON$/);
	});
});
