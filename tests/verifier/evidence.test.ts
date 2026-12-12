import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	type VerificationEvidence,
} from "@/types/index.ts";
import {
	captureFindingReproduction,
	sendScopedRequest,
	summarizeVerificationEvidence,
	verifyDifferentialProbe,
} from "@/verifier/index.ts";



const request = { method: "GET" as const, url: "https://app.test/health", headers: { "X-Audit": "review" } };
const snapshot = { status: 200, bodyLength: 5, latencyMs: 1, structureHash: "plain", headers: {} };
const evidence: VerificationEvidence = {
	baselineRequest: request,
	baseline: snapshot,
	probeRequest: request,
	probeResponse: { ...snapshot, status: 403, bodyLength: 300, headers: { "Content-Type": "text/plain" }, bodySnippet: "a".repeat(300) },
	diff: { statusDelta: 203, lengthDelta: 295, latencyDeltaMs: 0, structureHashChanged: true, reflectionMatched: false, matchedIndicators: [] },
	verdict: { status: "Suspected", reason: "Response changed; review required" },
	curlCommand: "curl -sS -i -H 'X-Audit: review' 'https://app.test/health'",
};



describe("captured evidence metadata", () => {
	it("keeps the verdict and full snapshots while bounding the display excerpt", () => {
		const summary = summarizeVerificationEvidence(evidence);
		expect(summary).toMatchObject({ baselineStatus: 200, baselineLength: 5, probeStatus: 403, probeLength: 300, contentType: "text/plain" });
		expect(summary.bodySnippet).toHaveLength(250);
		expect(summary.probeResponse.bodySnippet).toHaveLength(300);
		expect(summary.verdict).toEqual(evidence.verdict);
		expect(summary.verificationCriteria?.pass.length).toBeGreaterThan(0);
		expect(summary.verificationCriteria?.fail.length).toBeGreaterThan(0);
		expect(summary.extracted).toBeUndefined();
		expect(evidence.baselineStatus).toBeUndefined();
	});

	it("does not invent missing content and isolates extracted output and reproduction copies", () => {
		const source = { ...evidence, probeResponse: snapshot, extracted: ["observed output"] };
		const summary = summarizeVerificationEvidence(source);
		expect(summary.bodySnippet).toBeUndefined();
		expect(summary.contentType).toBeUndefined();
		expect(summary.extracted).toEqual(["observed output"]);
		summary.extracted!.push("changed");
		expect(source.extracted).toEqual(["observed output"]);
		const reproduction = captureFindingReproduction(summary);
		expect(reproduction).toEqual({ ...request, curlCommand: evidence.curlCommand });
		reproduction.headers["X-Audit"] = "changed";
		expect(summary.probeRequest.headers["X-Audit"]).toBe("review");
	});

	it("records headers at dispatch and omits a GET body that fetch never received", async () => {
		const original = { ...request, headers: { "X-Audit": "before" }, body: "ignored" };
		const captured = await sendScopedRequest(original, {
			scope: { rawTarget: "https://app.test", allowedHosts: ["app.test"], allowedCidrs: [], allowedPorts: [443], allowSubdomains: false },
			fetchFn: (_url, init) => {
				expect(init?.body).toBeUndefined();
				original.headers["X-Audit"] = "after";
				expect(init?.headers).toEqual({ "X-Audit": "before" });
				return Promise.resolve(new Response("ok"));
			},
		});
		expect(captured.request?.body).toBeUndefined();
		expect(captured.request?.headers).toEqual({ "X-Audit": "before" });
	});

	it("pairs final redirect response metadata with the dispatched method and URL", async () => {
		const result = await verifyDifferentialProbe({
			scope: { rawTarget: "https://app.test", allowedHosts: ["app.test"], allowedCidrs: [], allowedPorts: [443], allowSubdomains: false },
			baselineRequest: request,
			probeRequest: { ...request, method: "POST", url: "https://app.test/redirect", body: "view=summary" },
			fetchFn: (url) => Promise.resolve(url.endsWith("/redirect")
				? new Response(null, { status: 303, headers: { Location: "/health" } })
				: new Response("ready", { headers: { "Content-Type": "text/plain" } })),
		});
		const reproduction = captureFindingReproduction(result.evidence);
		expect(reproduction.method).toBe("GET");
		expect(reproduction.url).toBe(request.url);
		expect(reproduction.body).toBeUndefined();
		expect(reproduction.curlCommand).not.toContain("POST");
		expect(reproduction.curlCommand).not.toContain("--data-raw");
		expect(result.evidence).toMatchObject({ baselineStatus: 200, baselineLength: 5, probeStatus: 200, probeLength: 5, bodySnippet: "ready" });
		expect(result.status).toBe("FalsePositive");
	});
});
