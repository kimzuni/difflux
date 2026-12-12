import {
	type FindingReproduction,
	type VerificationEvidence,
} from "@/types/index.ts";



const BODY_SNIPPET_LIMIT = 250;



/** Adds report summaries from captured responses without changing the verifier's verdict. */
export function summarizeVerificationEvidence(evidence: VerificationEvidence): VerificationEvidence {
	const captured = structuredClone(evidence);
	const contentType = Object.entries(captured.probeResponse.headers)
		.find(([name]) => name.toLowerCase() === "content-type")?.[1];
	return {
		...captured,
		baselineStatus: captured.baseline.status,
		baselineLength: captured.baseline.bodyLength,
		probeStatus: captured.probeResponse.status,
		probeLength: captured.probeResponse.bodyLength,
		contentType,
		bodySnippet: captured.probeResponse.bodySnippet?.slice(0, BODY_SNIPPET_LIMIT),
		verificationCriteria: {
			pass: [
				"A finding-specific signal is supported by the captured response or differential metrics.",
				"The signal is not explained by the baseline or an available missing-path control.",
			],
			fail: [
				"No finding-specific signal is supported by the captured evidence.",
				"The same signal is present in the baseline or an available missing-path control.",
			],
		},
	};
}

/** Copies an existing captured request and command without generating or sending a new request. */
export function captureFindingReproduction(evidence: VerificationEvidence): FindingReproduction {
	return structuredClone({ ...evidence.probeRequest, curlCommand: evidence.curlCommand });
}
