import {
	afterAll,
	beforeAll,
	describe,
	expect,
	it,
} from "bun:test";

import {
	assertHttpChainUrl,
	executeHypothesisChain,
	extractRuleValue,
	substituteTemplateVars,
} from "@/ai/index.ts";
import {
	type TargetScope,
} from "@/types/index.ts";



let server: ReturnType<typeof Bun.serve>;
let baseUrl: string;
let scope: TargetScope;



beforeAll(() => {
	server = Bun.serve({
		hostname: "127.0.0.1",
		port: 0,
		fetch(req) {
			const url = new URL(req.url);

			if (url.pathname === "/auth/token" && req.method === "POST") {
				return new Response(JSON.stringify({ token: "tok_999" }), {
					status: 200,
					headers: {
						"Content-Type": "application/json",
						"Set-Cookie": "sid=cookie_abc; Path=/; HttpOnly",
					},
				});
			}

			if (url.pathname === "/api/admin") {
				const auth = req.headers.get("authorization");
				const cookie = req.headers.get("cookie") ?? "";
				if (auth === "Bearer tok_999" && cookie.includes("sid=cookie_abc")) {
					return new Response(JSON.stringify({ panel: "ADMIN_GRANTED" }), {
						status: 200,
						headers: { "Content-Type": "application/json" },
					});
				}
				return new Response(JSON.stringify({ error: "forbidden" }), {
					status: 403,
					headers: { "Content-Type": "application/json" },
				});
			}

			return new Response("Not Found", { status: 404 });
		},
	});

	baseUrl = `http://127.0.0.1:${server.port}`;
	scope = {
		rawTarget: baseUrl,
		allowedHosts: ["127.0.0.1"],
		allowedCidrs: ["127.0.0.1/32"],
		allowedPorts: [server.port!],
		allowSubdomains: false,
	};
});

afterAll(async () => {
	await server.stop(true);
});



describe("multi-step HTTP chainer", () => {
	it("substitutes template variables and preserves unresolved placeholders", () => {
		expect(substituteTemplateVars("Bearer {{token}} / {{missing}}", { token: "abc" })).toBe("Bearer abc / {{missing}}");
	});

	it("parses multiple Set-Cookie headers with Expires commas and special-char cookie names safely", () => {
		const mockResponse = {
			body: "token=abc123",
			snapshot: {
				status: 200,
				bodyLength: 12,
				latencyMs: 5,
				structureHash: "h",
				headers: {
					"x-session-id": "sess_777",
					"x-custom": "prefix:val_99",
					"set-cookie": [
						"theme=dark; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Path=/",
						"app.sid+1=tok_special_42; Expires=Thu, 22 Oct 2026 07:28:00 GMT; HttpOnly",
					].join(", "),
				},
			},
		};

		expect(extractRuleValue({ name: "app.sid+1", from: "cookie", pattern: "app.sid+1" }, mockResponse)).toBe("tok_special_42");
		expect(extractRuleValue({ name: "appXsid1", from: "cookie", pattern: "appXsid1" }, mockResponse)).toBeUndefined();
		expect(extractRuleValue({ name: "s", from: "header", pattern: "X-Session-Id" }, mockResponse)).toBe("sess_777");
		expect(extractRuleValue({ name: "c", from: "header", pattern: "prefix:([a-z0-9_]+)" }, mockResponse)).toBe("val_99");
		expect(extractRuleValue({ name: "bad", from: "header", pattern: "[invalid" }, mockResponse)).toBeUndefined();
		expect(extractRuleValue({ name: "badBody", from: "body", pattern: "[invalid" }, mockResponse)).toBeUndefined();
		expect(extractRuleValue({ name: "badCookie", from: "cookie", pattern: "[invalid" }, mockResponse)).toBeUndefined();
	});

	it("propagates extracted auth token and cookie automatically and records extraction warnings", async () => {
		const chainRes = await executeHypothesisChain(
			{
				title: "Auto-Propagated Auth Chain",
				category: "auth",
				severity: "high",
				targetEndpoint: `${baseUrl}/api/admin`,
				rationale: "Extracted token and cookie should propagate automatically.",
				steps: [
					{
						name: "fetch-token",
						method: "POST",
						url: `${baseUrl}/auth/token`,
						extract: [
							{ name: "authToken", from: "body", pattern: "\"token\":\"([^\"]+)\"" },
							{ name: "sid", from: "cookie", pattern: "sid" },
							{ name: "Content-Type", from: "header", pattern: "content-type" },
							{ name: "missingVal", from: "body", pattern: "DOES_NOT_EXIST_(\\d+)" },
						],
					},
					{
						name: "access-admin-implicit",
						method: "GET",
						url: `${baseUrl}/api/admin`,
					},
				],
				expectedIndicators: ["ADMIN_GRANTED"],
			},
			{ scope },
		);

		expect(chainRes.status).toBe("Confirmed");
		expect(chainRes.finding?.reproduction).toEqual({ ...chainRes.finding!.evidence!.probeRequest, curlCommand: chainRes.finding!.evidence!.curlCommand });
		expect(chainRes.finding?.evidence?.diff.matchedIndicators).toEqual(["ADMIN_GRANTED"]);
		expect(chainRes.authContext?.headers["Content-Type"]).toContain("application/json");
		expect(chainRes.warnings[0]).toContain("failed to extract \"missingVal\"");
	});

	it("handles empty steps and rejects out-of-scope steps", async () => {
		const emptyRes = await executeHypothesisChain(
			{
				title: "Empty Steps",
				category: "other",
				severity: "info",
				targetEndpoint: `${baseUrl}/api/admin`,
				rationale: "No steps",
				steps: [],
				expectedIndicators: [],
			},
			{ scope },
		);
		expect(emptyRes.status).toBe("FalsePositive");
		expect(emptyRes.warnings[0]).toContain("no steps");

		let caught: unknown;
		try {
			await executeHypothesisChain(
				{
					title: "Out of Scope Attempt",
					category: "ssrf",
					severity: "high",
					targetEndpoint: "https://evil.example.com/secret",
					rationale: "Should be blocked by scope lock.",
					steps: [{ name: "bad-step", method: "GET", url: "https://evil.example.com/secret" }],
					expectedIndicators: [],
				},
				{ scope },
			);
		} catch (error) {
			caught = error;
		}
		expect(caught).toBeInstanceOf(Error);
	});

	it("enforces HTTP(S)-only URLs and blocks non-HTTP service ports in chainer", async () => {
		expect(() => assertHttpChainUrl("http://127.0.0.1/api", new Set([22]))).not.toThrow();
		expect(() => assertHttpChainUrl("https://127.0.0.1/api", new Set([22]))).not.toThrow();
		expect(() => assertHttpChainUrl("ssh://127.0.0.1:22")).toThrow("Non-HTTP URL blocked");
		expect(() => assertHttpChainUrl("ftp://127.0.0.1:21")).toThrow("Non-HTTP URL blocked");
		expect(() => assertHttpChainUrl("http://127.0.0.1:22/", new Set([22]))).toThrow("Non-HTTP service port 22 blocked");
		expect(() => assertHttpChainUrl("https://127.0.0.1/", new Set([443]))).toThrow("Non-HTTP service port 443 blocked");

		let caughtNonHttp: unknown;
		try {
			await executeHypothesisChain(
				{
					title: "FTP Setup Step",
					category: "auth",
					severity: "medium",
					targetEndpoint: `${baseUrl}/api/admin`,
					rationale: "Setup step targets non-HTTP port.",
					steps: [
						{ name: "ftp", method: "GET", url: "http://127.0.0.1:21/" },
						{ name: "final", method: "GET", url: `${baseUrl}/api/admin` },
					],
					expectedIndicators: [],
				},
				{ scope: { ...scope, allowedPorts: [] }, nonHttpPorts: new Set([21]) },
			);
		} catch (error) {
			caughtNonHttp = error;
		}
		expect(caughtNonHttp).toBeInstanceOf(Error);
		expect((caughtNonHttp as Error).message).toContain("Non-HTTP service port 21 blocked");
	});
});
