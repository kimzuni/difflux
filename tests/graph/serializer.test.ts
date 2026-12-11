import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildAttackSurfaceGraph,
	serializeGraphForAI,
} from "@/graph/index.ts";



describe("serializeGraphForAI", () => {
	it("serializes a compact AI context JSON respecting maxEndpoints and redacting auth secrets", () => {
		const graph = buildAttackSurfaceGraph({
			target: "http://app.local:8080",
			services: [
				{
					host: "app.local",
					port: 8080,
					protocol: "tcp",
					service: "http",
					isHttp: true,
					scheme: "http",
					technologies: ["nginx"],
				},
				{
					host: "app.local",
					port: 22,
					protocol: "tcp",
					service: "ssh",
					product: "OpenSSH",
					isHttp: false,
					technologies: ["openssh"],
				},
			],
			endpoints: [
				{
					id: "1",
					url: "http://app.local:8080/a",
					method: "GET",
					path: "/a",
					queryParams: [],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 0,
					tags: [],
					source: "katana",
				},
				{
					id: "2",
					url: "ssh://app.local:22",
					method: "GET",
					path: "/",
					queryParams: [],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 0,
					tags: [],
					source: "manual",
				},
			],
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
		expect(serialized).not.toContain("OpenSSH");
		expect(serialized).not.toContain("ssh://");

		const parsed = JSON.parse(serialized) as {
			services: { service: string }[];
			endpoints: { url: string }[];
			omittedEndpoints: number;
			authContexts: { name: string; headerKeys: string[]; cookieKeys: string[] }[];
		};
		expect(parsed.services.map((s) => s.service)).toEqual(["http"]);
		expect(parsed.endpoints).toHaveLength(1);
		expect(parsed.omittedEndpoints).toBe(1);
		expect(parsed.authContexts[0]?.headerKeys).toEqual(["Authorization"]);
		expect(parsed.authContexts[0]?.cookieKeys).toEqual(["sid"]);
	});
});
