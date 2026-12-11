import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildAttackSurfaceGraph,
	enrichGraphPageContext,
	parseHtmlPageContext,
	serializeGraphForAI,
} from "@/graph/index.ts";
import {
	type TargetScope,
} from "@/types/index.ts";



const TEST_SCOPE: TargetScope = {
	rawTarget: "http://192.168.56.114",
	allowedHosts: ["192.168.56.114"],
	allowedCidrs: [],
	allowedPorts: [],
	allowSubdomains: false,
};



describe("graph page context extraction and enrichment", () => {
	it("extracts title, generator, form fields, body snippet, and CMS/header tech clues", () => {
		const html = `
			<html>
				<head>
					<title>  Secret WordPress Blog  </title>
					<meta content="WordPress 4.7.1" name="generator" />
					<style>.hidden { display: none; }</style>
				</head>
				<body>
					<script>var ignored = 1;</script>
					<link rel="stylesheet" href="/secret/wp-content/themes/main.css" />
					<form action="/secret/wp-login.php" method="POST">
						<input type="text" name="log" />
						<input type="password" name="pwd" />
					</form>
					<p>Welcome to the hidden portal.</p>
				</body>
			</html>
		`;
		const ctx = parseHtmlPageContext(html, { "x-powered-by": "PHP/7.0.33" });
		expect(ctx.pageTitle).toBe("Secret WordPress Blog");
		expect(ctx.generator).toBe("WordPress 4.7.1");
		expect(ctx.formFields).toEqual(["log", "pwd"]);
		expect(ctx.technologies).toContain("wordpress");
		expect(ctx.technologies).toContain("php");
		expect(ctx.bodySnippet).toContain("Welcome to the hidden portal.");
		expect(ctx.bodySnippet).not.toContain("var ignored");
	});

	it("enriches graph endpoints with fetched HTML context, merges technologies, and skips errors gracefully", async () => {
		const graph = buildAttackSurfaceGraph({
			target: "http://192.168.56.114/",
			endpoints: [
				{
					id: "GET:http://192.168.56.114/secret/",
					url: "http://192.168.56.114/secret/",
					method: "GET",
					path: "/secret/",
					queryParams: ["s"],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 5,
					tags: [],
					source: "ffuf",
				},
				{
					id: "GET:http://192.168.56.114/empty",
					url: "http://192.168.56.114/empty",
					method: "GET",
					path: "/empty",
					queryParams: [],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 1,
					tags: [],
					source: "katana",
				},
				{
					id: "GET:http://192.168.56.114/unreachable",
					url: "http://192.168.56.114/unreachable",
					method: "GET",
					path: "/unreachable",
					queryParams: [],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 1,
					tags: [],
					source: "katana",
				},
			],
		});

		await enrichGraphPageContext(graph, {
			scope: TEST_SCOPE,
			timeoutMs: 2_000,
			fetchFn: (url) => {
				if (url.includes("/unreachable")) return Promise.reject(new Error("ECONNREFUSED"));
				if (url.includes("/empty")) return Promise.resolve(new Response("", { status: 204 }));
				return Promise.resolve(new Response(
					`<html><head><title>Portal</title><meta name="generator" content="WordPress 5.0"/></head><body><form><input name="user"/></form>Hello Portal</body></html>`,
					{ status: 200, headers: { "content-type": "text/html", "x-powered-by": "PHP/7.4" } },
				));
			},
		});

		const secretEp = graph.endpoints.find((e) => e.path === "/secret/");
		expect(secretEp?.pageTitle).toBe("Portal");
		expect(secretEp?.generator).toBe("WordPress 5.0");
		expect(secretEp?.formFields).toContain("user");
		expect(secretEp?.bodySnippet).toContain("Hello Portal");
		expect(graph.technologies).toContain("wordpress");
		expect(graph.technologies).toContain("php");

		const serialized = serializeGraphForAI(graph);
		expect(serialized).toContain("\"pageTitle\":\"Portal\"");
		expect(serialized).toContain("\"generator\":\"WordPress 5.0\"");
		expect(serialized).toContain("\"bodySnippet\"");
	});
});
