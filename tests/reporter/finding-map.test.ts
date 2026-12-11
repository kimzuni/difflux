import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildUrlKey,
	mapFindingsToEndpoints,
	mapUnmappedFindingsToServices,
	serviceLookupKey,
	summarizeWarnings,
} from "@/reporter/index.ts";
import {
	type EndpointNode,
	type ServiceNode,
	type VulnerabilityFinding,
} from "@/types/index.ts";



function makeFinding(id: string, endpointUrl: string): VulnerabilityFinding {
	return {
		id,
		title: `Finding ${id}`,
		severity: "medium",
		status: "Confirmed",
		category: "nuclei",
		endpointUrl,
		description: "Test finding",
		source: "nuclei",
		detectedAt: "2026-12-11T00:00:00.000Z",
	};
}



describe("finding-map helpers", () => {
	it("normalizes URL keys and maps findings to endpoints with trailing-slash fallback", () => {
		expect(buildUrlKey("http://Example.Local/app/", false)).toBe("http://example.local/app/");
		expect(buildUrlKey("http://Example.Local/app/", true)).toBe("http://example.local/app");
		expect(buildUrlKey("http://Example.Local/", true)).toBe("http://example.local/");
		expect(buildUrlKey("not-a-url", true)).toBe("not-a-url");

		const endpoints: EndpointNode[] = [
			{
				id: "ep-1",
				url: "http://192.168.56.114/secret",
				method: "GET",
				path: "/secret",
				queryParams: [],
				formFields: [],
				headers: {},
				authRequired: false,
				attackSurfaceScore: 2,
				tags: [],
				source: "ffuf",
			},
		];
		const mapped = mapFindingsToEndpoints(endpoints, [
			makeFinding("exact", "http://192.168.56.114/secret"),
			makeFinding("slash", "http://192.168.56.114/secret/"),
			makeFinding("other", "192.168.56.114:22"),
		]);
		expect(mapped.byEndpointId.get("ep-1")?.map((f) => f.id)).toEqual(["exact", "slash"]);
		expect(mapped.unmappedFindings.map((f) => f.id)).toEqual(["other"]);
	});

	it("classifies unmapped findings into services (host:port), hosts, and root fallback", () => {
		const services: ServiceNode[] = [
			{ host: "192.168.56.114", port: 22, protocol: "tcp", service: "ssh", isHttp: false, technologies: [] },
			{ host: "192.168.56.114", port: 80, protocol: "tcp", service: "http", isHttp: true, scheme: "http", technologies: [] },
			{ host: "192.168.56.114", port: 443, protocol: "tcp", service: "https", isHttp: true, scheme: "https", technologies: [] },
			{ host: "::1", port: 2222, protocol: "tcp", service: "ssh", isHttp: false, technologies: [] },
		];

		const classified = mapUnmappedFindingsToServices(services, [
			makeFinding("ssh", "192.168.56.114:22"),
			makeFinding("http", "http://192.168.56.114/hidden"),
			makeFinding("https", "https://192.168.56.114/tls-info"),
			makeFinding("ipv6", "[::1]:2222"),
			makeFinding("host-port-miss", "http://192.168.56.114:9090/metrics"),
			makeFinding("host-bare", "192.168.56.114"),
			makeFinding("unknown-host", "http://10.0.0.5/info"),
			makeFinding("empty", "   "),
			makeFinding("invalid", "http://[::1"),
		]);

		expect(classified.byServiceKey.get(serviceLookupKey("192.168.56.114", 22))?.map((f) => f.id)).toEqual(["ssh"]);
		expect(classified.byServiceKey.get(serviceLookupKey("192.168.56.114", 80))?.map((f) => f.id)).toEqual(["http"]);
		expect(classified.byServiceKey.get(serviceLookupKey("192.168.56.114", 443))?.map((f) => f.id)).toEqual(["https"]);
		expect(classified.byServiceKey.get(serviceLookupKey("::1", 2222))?.map((f) => f.id)).toEqual(["ipv6"]);
		expect(classified.byHost.get("192.168.56.114")?.map((f) => f.id)).toEqual(["host-port-miss", "host-bare"]);
		expect(classified.unmappedFindings.map((f) => f.id)).toEqual(["unknown-host", "empty", "invalid"]);

		expect(summarizeWarnings([
			"Probe heuristic:canary:1 skipped: Host \"vtcsec\" is outside allowed scope",
			"Probe heuristic:custom:2 skipped: Host \"vtcsec\" is outside allowed scope",
			"nuclei exited with code 1",
		])).toEqual([
			"Probe skipped: Host \"vtcsec\" is outside allowed scope (x2)",
			"nuclei exited with code 1",
		]);
	});
});
