import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildAttackSurfaceGraph,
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
		expect(graph.endpoints).toHaveLength(3);
		expect(graph.endpoints[0]?.path).toBe("/admin/export");
		expect(graph.endpoints[0]?.queryParams).toEqual(["file", "id"]);
		expect(graph.endpoints[0]?.formFields).toEqual(["token", "redirect"]);
		expect(graph.technologies).toEqual(["api", "express", "nginx"]);
	});

	it("falls back to raw URL key when an endpoint URL is relative or non-standard", () => {
		const graph = buildAttackSurfaceGraph({
			target: "http://app.local:8080",
			endpoints: [
				{
					id: "rel",
					url: "/relative-only",
					method: "GET",
					path: "/relative-only",
					queryParams: [],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 0,
					tags: [],
					source: "manual",
				},
			],
		});
		expect(graph.endpoints[0]?.id).toBe("GET:/relative-only");
	});
});
