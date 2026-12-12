import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildKatanaSeeds,
	discoverHttpBaseUrls,
	extractSubdirFuzzTargets,
} from "@/orchestrator/index.ts";
import {
	type EndpointNode,
	type ServiceNode,
	type TargetScope,
} from "@/types/index.ts";



const SCOPE: TargetScope = {
	rawTarget: "http://app.local",
	allowedHosts: ["app.local"],
	allowedCidrs: [],
	allowedPorts: [],
	allowSubdomains: false,
};



describe("recon seed builders", () => {
	it("discovers in-scope HTTP/HTTPS base URLs from nmap services and filters out-of-scope entries", () => {
		const services: ServiceNode[] = [
			{ host: "app.local", port: 22, protocol: "tcp", service: "ssh", isHttp: false, technologies: [] },
			{ host: "app.local", port: 80, protocol: "tcp", service: "http", isHttp: true, scheme: "http", technologies: [] },
			{ host: "app.local", port: 8080, protocol: "tcp", service: "http", isHttp: true, technologies: [] },
			{ host: "app.local", port: 443, protocol: "tcp", service: "https", isHttp: true, scheme: "https", technologies: [] },
			{ host: "evil.external", port: 80, protocol: "tcp", service: "http", isHttp: true, scheme: "http", technologies: [] },
		];

		const urls = discoverHttpBaseUrls(new URL("http://app.local/"), services, SCOPE);
		expect(urls).toEqual([
			"http://app.local/",
			"http://app.local:8080/",
			"https://app.local/",
		]);
	});

	it("builds bounded katana seeds from base URLs, ffuf endpoints, and in-scope redirects", () => {
		const endpoints: EndpointNode[] = [
			{
				id: "GET:http://app.local/admin",
				url: "http://app.local/admin",
				method: "GET",
				path: "/admin",
				queryParams: [],
				formFields: [],
				headers: { location: "/admin/login" },
				authRequired: false,
				attackSurfaceScore: 0,
				tags: [],
				source: "ffuf",
			},
			{
				id: "GET:http://app.local/redir-out",
				url: "http://app.local/redir-out",
				method: "GET",
				path: "/redir-out",
				queryParams: [],
				formFields: [],
				headers: { location: "https://evil.example.com/steal" },
				authRequired: false,
				attackSurfaceScore: 0,
				tags: [],
				source: "ffuf",
			},
			{
				id: "GET:https://evil.example.com/bad",
				url: "https://evil.example.com/bad",
				method: "GET",
				path: "/bad",
				queryParams: [],
				formFields: [],
				headers: {},
				authRequired: false,
				attackSurfaceScore: 0,
				tags: [],
				source: "ffuf",
			},
		];

		const seeds = buildKatanaSeeds(["http://app.local/"], endpoints, SCOPE, 10);
		expect(seeds).toEqual([
			"http://app.local/",
			"http://app.local/admin",
			"http://app.local/admin/login",
			"http://app.local/redir-out",
		]);
		expect(buildKatanaSeeds(["http://app.local/"], endpoints, SCOPE, 2)).toEqual([
			"http://app.local/",
			"http://app.local/admin",
		]);

		expect(extractSubdirFuzzTargets(["http://app.local/"], [
			{ ...endpoints[0]!, url: "http://app.local/secret", path: "/secret", headers: { location: "/secret/" }, statusCode: 301 },
			{ ...endpoints[0]!, url: "http://app.local/index.php", path: "/index.php", headers: {}, statusCode: 200 },
			{ ...endpoints[1]!, statusCode: 301 },
			{ ...endpoints[2]!, statusCode: 200 },
		], SCOPE, 2)).toEqual(["http://app.local/secret/"]);
	});
});
