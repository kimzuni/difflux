import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildAttackSurfaceGraph,
	scoreEndpoint,
	serializeGraphForAI,
} from "@/graph/index.ts";
import {
	type EndpointNode,
	type ServiceNode,
} from "@/types/index.ts";



describe("attack surface graph builder", () => {
	const services: ServiceNode[] = [
		{
			host: "app.local",
			port: 8080,
			protocol: "tcp",
			service: "http",
			product: "nginx",
			version: "1.25.4",
			isHttp: true,
			scheme: "http",
			technologies: ["nginx"],
		},
		{
			host: "app.local",
			port: 8080,
			protocol: "tcp",
			service: "http",
			isHttp: true,
			scheme: "http",
			technologies: ["express"],
		},
	];

	const endpoints: EndpointNode[] = [
		{
			id: "1",
			url: "http://app.local:8080/about",
			method: "GET",
			path: "/about",
			queryParams: [],
			formFields: [],
			headers: {},
			statusCode: 200,
			authRequired: false,
			attackSurfaceScore: 0,
			tags: [],
			source: "katana",
		},
		{
			id: "2",
			url: "http://app.local:8080/admin/export?file=report.csv",
			method: "POST",
			path: "/admin/export",
			queryParams: ["file"],
			formFields: ["token", "redirect"],
			headers: {},
			statusCode: 403,
			contentType: "application/json",
			authRequired: true,
			attackSurfaceScore: 0,
			tags: ["express"],
			source: "katana",
		},
		{
			id: "3",
			url: "http://app.local:8080/admin/export?id=10",
			method: "POST",
			path: "/admin/export",
			queryParams: ["id"],
			formFields: ["token"],
			headers: {},
			statusCode: 403,
			authRequired: true,
			attackSurfaceScore: 0,
			tags: ["api"],
			source: "katana",
		},
	];

	it("deduplicates services and endpoints while merging parameters and technologies", () => {
		const graph = buildAttackSurfaceGraph({
			target: "http://app.local:8080",
			services,
			endpoints,
			generatedAt: "2026-12-10T00:00:00.000Z",
		});

		expect(graph.services).toHaveLength(1);
		expect(graph.services[0]?.technologies).toEqual(["nginx", "express"]);

		// Root "/" synthesized from HTTP service + "/about" + merged "/admin/export"
		expect(graph.endpoints).toHaveLength(3);
		const adminEp = graph.endpoints[0];
		expect(adminEp?.path).toBe("/admin/export");
		expect(adminEp?.queryParams).toEqual(["file", "id"]);
		expect(adminEp?.formFields).toEqual(["token", "redirect"]);
		expect(graph.technologies).toEqual(["api", "express", "nginx"]);
	});

	it("scores high-risk parameterized endpoints higher than static pages", () => {
		const low = scoreEndpoint(endpoints[0]!);
		const high = scoreEndpoint(endpoints[1]!);
		expect(high).toBeGreaterThan(low);
		expect(high).toBeLessThanOrEqual(100);
	});

	it("serializes a compact AI context JSON respecting maxEndpoints and redacting auth secrets", () => {
		const graph = buildAttackSurfaceGraph({
			target: "http://app.local:8080",
			services,
			endpoints,
			authContexts: [
				{
					name: "admin-session",
					headers: { Authorization: "Bearer super-secret-value" },
					cookies: { sid: "secret-cookie-value" },
					sourceEndpoint: "/login",
				},
			],
		});

		const serialized = serializeGraphForAI(graph, { maxEndpoints: 1 });
		expect(serialized).not.toContain("super-secret-value");
		expect(serialized).not.toContain("secret-cookie-value");

		const parsed = JSON.parse(serialized) as {
			endpoints: { url: string; score: number }[];
			omittedEndpoints: number;
			authContexts: { name: string; headerKeys: string[]; cookieKeys: string[] }[];
		};
		expect(parsed.endpoints).toHaveLength(1);
		expect(parsed.omittedEndpoints).toBe(2);
		expect(parsed.authContexts[0]?.headerKeys).toEqual(["Authorization"]);
		expect(parsed.authContexts[0]?.cookieKeys).toEqual(["sid"]);
	});
});
