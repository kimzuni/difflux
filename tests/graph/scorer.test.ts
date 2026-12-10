import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	scoreEndpoint,
} from "@/graph/index.ts";
import {
	type EndpointNode,
} from "@/types/index.ts";



describe("scoreEndpoint", () => {
	it("ranks parameterized, mutating, auth-protected endpoints above static GET pages", () => {
		const staticPage: EndpointNode = {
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
		};
		const adminApi: EndpointNode = {
			id: "2",
			url: "http://app.local:8080/admin/export?file=a&id=1",
			method: "POST",
			path: "/admin/export",
			queryParams: ["file", "id"],
			formFields: ["token", "redirect"],
			headers: {},
			statusCode: 403,
			contentType: "application/json",
			authRequired: true,
			attackSurfaceScore: 0,
			tags: [],
			source: "katana",
		};

		const low = scoreEndpoint(staticPage);
		const high = scoreEndpoint(adminApi);
		expect(high).toBeGreaterThan(low);
		expect(high).toBeLessThanOrEqual(100);
	});
});
