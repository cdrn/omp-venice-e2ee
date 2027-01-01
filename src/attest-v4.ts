import { randomBytes } from "node:crypto";
import {
	type AttestationEvidence,
	type AttestationEventLog,
	type ComposeManagerAttestation,
	isVerificationError,
	type ModelAttestation,
	verifyGatewayAttestation,
	verifyModelAttestation,
} from "@nearai/inference-sdk/node";
import { type FetchImpl, VeniceE2EEError } from "./e2ee";

const SIGNING_ALGO = "ed25519";
// The SDK's default policy also accepts out-of-date hardware.
const POLICY = { acceptedTcbStatuses: ["UpToDate"] } as const;

type Fields = Record<string, unknown>;

function record(value: unknown): Fields {
	if (!value || typeof value !== "object" || Array.isArray(value)) {
		throw new VeniceE2EEError("invalid near-v4 attestation object");
	}
	return value as Fields;
}

function text(value: unknown): string {
	if (typeof value !== "string" || !value) throw new VeniceE2EEError("incomplete near-v4 attestation evidence");
	return value;
}

function key(value: unknown): string {
	if (typeof value !== "string" || !/^(?:0x)?[a-f0-9]{64}$/i.test(value)) {
		throw new VeniceE2EEError("invalid near-v4 Ed25519 key");
	}
	return value.slice(-64).toLowerCase();
}

function eventLog(value: unknown): AttestationEventLog {
	if (typeof value !== "string" && !Array.isArray(value)) throw new VeniceE2EEError("invalid near-v4 event log");
	return value;
}

function evidence(report: Fields, nonce: string): AttestationEvidence {
	if (report.request_nonce !== nonce || report.signing_algo !== SIGNING_ALGO) {
		throw new VeniceE2EEError("near-v4 attestation nonce or signing algorithm mismatch");
	}
	const raw = record(report.info).tcb_info;
	const tcb = record(typeof raw === "string" ? JSON.parse(raw) : raw);
	return {
		appCompose: text(tcb.app_compose),
		eventLog: eventLog(report.event_log),
		intelQuote: text(report.intel_quote),
		nonce: report.request_nonce,
		signer: { signingAddress: key(report.signing_address), signingAlgo: SIGNING_ALGO },
	};
}

// Some workers also supply a quote for the deployment actions. Don't drop it
// when translating Venice's wire format to the SDK's standalone verifier.
function composeManager(value: unknown): ComposeManagerAttestation | undefined {
	if (value === undefined) return;
	const manager = record(value);
	if (!Array.isArray(manager.actions)) throw new VeniceE2EEError("invalid near-v4 Compose Manager evidence");
	return {
		actions: manager.actions,
		actionsHash: text(manager.actions_hash),
		nonce: text(manager.nonce),
		intelQuote: text(manager.quote),
		eventLog: eventLog(manager.event_log),
		reportedQuoteData: manager.report_data === undefined ? undefined : text(manager.report_data),
	};
}

async function verify(report: Fields, model: string, nonce: string, signal: AbortSignal) {
	const upstreamModel = report.upstream_model;
	if (
		report.verified !== true ||
		report.protocol !== "near-v4" ||
		report.model !== model ||
		report.nonce !== nonce ||
		report.signing_algo !== SIGNING_ALGO ||
		typeof upstreamModel !== "string" ||
		!/^[A-Za-z0-9_.:/-]{1,128}$/.test(upstreamModel) ||
		(report.model_name !== undefined && report.model_name !== upstreamModel) ||
		(report.request_nonce !== undefined && report.request_nonce !== nonce)
	) {
		throw new VeniceE2EEError("near-v4 attestation envelope mismatch");
	}
	const workers = report.model_attestations;
	if (
		!Array.isArray(workers) ||
		!workers.length ||
		(report.candidates_verified !== undefined && report.candidates_verified !== workers.length)
	) {
		throw new VeniceE2EEError("incomplete near-v4 model attestations");
	}
	const models = workers.map((value: unknown): ModelAttestation => {
		const worker = record(value);
		if (worker.model_name !== upstreamModel) throw new VeniceE2EEError("near-v4 upstream model mismatch");
		return {
			...evidence(worker, nonce),
			signingPublicKey: key(worker.signing_public_key),
			nvidiaPayload: text(worker.nvidia_payload),
			reportedQuoteData: worker.report_data === undefined ? undefined : text(worker.report_data),
			composeManagerAttestation: composeManager(worker.compose_manager_attestation),
		};
	});
	const gateway = record(report.gateway_attestation);
	const clientBinding = { nonce };
	await verifyGatewayAttestation({
		attestation: {
			...evidence(gateway, nonce),
			reportedQuoteData: text(gateway.report_data),
			spkiFingerprint: gateway.tls_cert_fingerprint === undefined ? undefined : text(gateway.tls_cert_fingerprint),
		},
		clientBinding,
		policy: POLICY,
	});
	signal.throwIfAborted();
	const [publicKey] = await Promise.all(
		models.map(async attestation => {
			const verified = await verifyModelAttestation({
				attestation,
				clientBinding,
				policy: { ...POLICY, gpuEvidence: "required" },
			});
			if (!verified.signingPublicKey || verified.gpuEvidence !== "verified") {
				throw new VeniceE2EEError("missing verified near-v4 model key or GPU evidence");
			}
			return verified.signingPublicKey;
		}),
	);
	// Venice also flattens the selected worker into the envelope. Never take
	// the encryption key from there instead of the verified model evidence.
	if (
		!publicKey ||
		(report.signing_public_key !== undefined && key(report.signing_public_key) !== publicKey) ||
		(report.signing_address !== undefined && key(report.signing_address) !== publicKey)
	) {
		throw new VeniceE2EEError("near-v4 attestation key mismatch");
	}
	return { upstreamModel, modelKey: { publicKey, signingAlgo: SIGNING_ALGO } } as const;
}

/** Fetch a fresh public Venice report and verify the gateway and every worker locally. */
export async function attestV4(
	base: FetchImpl,
	apiRoot: string,
	model: string,
	signal: AbortSignal,
): Promise<{ upstreamModel: string; modelKey: { publicKey: string; signingAlgo: "ed25519" } }> {
	signal.throwIfAborted();
	const nonce = randomBytes(32).toString("hex");
	const query = new URLSearchParams({ model, nonce, signing_algo: SIGNING_ALGO });
	try {
		const response = await base(`${apiRoot}/tee/attestation/near/4?${query}`, { signal, redirect: "error" });
		if (response.status !== 200) {
			throw new VeniceE2EEError(`near-v4 attestation request failed with HTTP ${response.status}`);
		}
		const report = record(await response.json());
		signal.throwIfAborted();
		// The SDK's Intel and NVIDIA requests don't take an AbortSignal. Bound
		// the wait and discard any verification that finishes after cancellation.
		const aborted = Promise.withResolvers<never>();
		const onAbort = () => aborted.reject(signal.reason);
		signal.addEventListener("abort", onAbort, { once: true });
		try {
			return await Promise.race([verify(report, model, nonce, signal), aborted.promise]);
		} finally {
			signal.removeEventListener("abort", onAbort);
		}
	} catch (error) {
		signal.throwIfAborted();
		if (error instanceof VeniceE2EEError) throw error;
		// External exceptions may include raw evidence or local network details.
		if (isVerificationError(error)) throw new VeniceE2EEError(`near-v4 verification failed: ${error.failure.code}`);
		if (error instanceof SyntaxError) throw new VeniceE2EEError("invalid near-v4 attestation JSON");
		throw new VeniceE2EEError("near-v4 attestation failed");
	}
}
