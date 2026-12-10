import {
	afterAll,
	beforeAll,
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildAttackSurfaceGraph,
} from "@/graph/index.ts";
import {
	parseKatanaJsonl,
	parseNmapXml,
} from "@/scanners/index.ts";
import {
	type TargetScope,
} from "@/types/index.ts";
import {
	assertNonDestructivePayload,
	generateHeuristicProbes,
	getDefaultCustomProbeTemplates,
	runHeuristicVerification,
} from "@/verifier/index.ts";



let server: ReturnType<typeof Bun.serve>;
let baseUrl: string;
let scope: TargetScope;



beforeAll(() => {
	server = Bun.serve({
		hostname: "127.0.0.1",
		port: 0,
		fetch(req) {
			const url = new URL(req.url);

			if (url.pathname === "/search") {
				const q = url.searchParams.get("q") ?? "";
				return new Response(`<html><body><h1>Search: ${q}</h1></body></html>`, {
					status: 200,
					headers: { "Content-Type": "text/html" },
				});
			}

			if (url.pathname === "/api/profile") {
				const id = url.searchParams.get("id") ?? "1";
				if (id === "2") {
					return new Response(
						JSON.stringify({ id: 2, user: "other-user", role: "admin", notes: "different-shape-data", extra: true }),
						{ status: 200, headers: { "Content-Type": "application/json" } },
					);
				}
				return new Response(JSON.stringify({ id: 1, user: "self" }), {
					status: 200,
					headers: { "Content-Type": "application/json" },
				});
			}

			if (url.pathname === "/echo-custom") {
				const input = url.searchParams.get("expr") ?? "";
				if (input === "CUSTOM_DIAG_MARKER") {
					return new Response("DIAG_TRIGGERED_OK", { status: 500 });
				}
				return new Response("normal response", { status: 200 });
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



describe("deterministic heuristic verifier (--no-ai pipeline)", () => {
	it("validates all entries returned by getDefaultCustomProbeTemplates as non-destructive and well-formed", () => {
		const templates = getDefaultCustomProbeTemplates();
		expect(Array.isArray(templates)).toBe(true);

		for (const tpl of templates) {
			expect(tpl.label.trim().length).toBeGreaterThan(0);
			expect(tpl.value.length).toBeGreaterThan(0);
			expect(() => assertNonDestructivePayload(tpl.value)).not.toThrow();
			if (tpl.expectedIndicators) {
				expect(Array.isArray(tpl.expectedIndicators)).toBe(true);
			}
			if (tpl.matchParam) {
				expect(typeof tpl.matchParam("id")).toBe("boolean");
			}
		}

		const graph = buildAttackSurfaceGraph({
			target: baseUrl,
			endpoints: [
				{
					id: `GET:${baseUrl}/check`,
					url: `${baseUrl}/check?id=1&file=sample.txt&q=hello`,
					method: "GET",
					path: "/check",
					queryParams: ["id", "file", "q"],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 50,
					tags: [],
					source: "manual",
				},
			],
		});

		const generated = generateHeuristicProbes(graph);
		const expectedCustomCount = ["id", "file", "q"].reduce((sum, paramName) => {
			return sum + templates.filter((tpl) => !tpl.matchParam || tpl.matchParam(paramName)).length;
		}, 0);
		const actualCustomCount = generated.filter((p) => p.id.startsWith("heuristic:custom:")).length;
		expect(actualCustomCount).toBe(expectedCustomCount);
	});

	it("runs end-to-end recon -> graph -> heuristic differential verification without AI", async () => {
		const nmapXml = `<?xml version="1.0"?>
			<nmaprun>
				<host>
					<address addr="127.0.0.1" addrtype="ipv4"/>
					<ports>
						<port protocol="tcp" portid="${server.port}">
							<state state="open"/>
							<service name="http" product="Bun"/>
						</port>
					</ports>
				</host>
			</nmaprun>`;

		const katanaJsonl = [
			JSON.stringify({
				request: { method: "GET", endpoint: `${baseUrl}/search?q=hello` },
				response: { status_code: 200, headers: { "content-type": "text/html" } },
			}),
			JSON.stringify({
				request: { method: "GET", endpoint: `${baseUrl}/api/profile?id=1` },
				response: { status_code: 200, headers: { "content-type": "application/json" } },
			}),
		].join("\n");

		const services = parseNmapXml(nmapXml, "127.0.0.1");
		const endpoints = parseKatanaJsonl(katanaJsonl);
		const graph = buildAttackSurfaceGraph({ target: baseUrl, services, endpoints });

		const result = await runHeuristicVerification(graph, {
			scope,
			concurrency: 2,
			tokenFactory: (idx) => `difflux_canary_test_${idx}`,
		});

		expect(result.warnings).toEqual([]);
		expect(result.probesExecuted).toBeGreaterThanOrEqual(3);

		const reflectionFinding = result.findings.find((f) => f.parameter === "q");
		expect(reflectionFinding?.status).toBe("Confirmed");
		expect(reflectionFinding?.source).toBe("heuristic");
		expect(reflectionFinding?.evidence?.diff.reflectionMatched).toBe(true);
		expect(reflectionFinding?.evidence?.curlCommand).toContain("difflux_canary_test_");
	});

	it("supports caller-supplied custom diagnostic probe templates", async () => {
		const graph = buildAttackSurfaceGraph({
			target: baseUrl,
			endpoints: [
				{
					id: `GET:${baseUrl}/echo-custom`,
					url: `${baseUrl}/echo-custom?expr=ok`,
					method: "GET",
					path: "/echo-custom",
					queryParams: ["expr"],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 50,
					tags: [],
					source: "manual",
				},
			],
		});

		const probes = generateHeuristicProbes(graph, {
			customTemplates: [
				{
					label: "Custom Diagnostic Check",
					category: "other",
					severity: "low",
					value: "CUSTOM_DIAG_MARKER",
					expectedIndicators: ["DIAG_TRIGGERED_OK"],
					matchParam: (name) => name === "expr",
				},
			],
		});
		expect(probes.some((p) => p.title.includes("Custom Diagnostic Check"))).toBe(true);

		const result = await runHeuristicVerification(graph, {
			scope,
			customTemplates: [
				{
					label: "Custom Diagnostic Check",
					category: "other",
					severity: "low",
					value: "CUSTOM_DIAG_MARKER",
					expectedIndicators: ["DIAG_TRIGGERED_OK"],
				},
			],
		});

		const customFinding = result.findings.find((f) => f.title.includes("Custom Diagnostic Check"));
		expect(customFinding?.status).toBe("Confirmed");
		expect(customFinding?.evidence?.diff.matchedIndicators).toEqual(["DIAG_TRIGGERED_OK"]);
	});
});
