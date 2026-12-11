import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildNonHttpTargets,
	buildParameterizedDastUrls,
	inferNucleiCategory,
	resolveNucleiTags,
} from "@/scanners/index.ts";
import {
	type EndpointNode,
	type ServiceNode,
} from "@/types/index.ts";



describe("resolveNucleiTags", () => {
	it("maps exact and substring technologies, services, and extra tags into deduplicated sorted tags", () => {
		const services: ServiceNode[] = [
			{
				host: "app.local",
				port: 8080,
				protocol: "tcp",
				service: "http",
				product: "Apache httpd",
				isHttp: true,
				scheme: "http",
				technologies: ["apache"],
			},
		];

		const tags = resolveNucleiTags(["Express", "nginx", "custom-wordpress-theme", "unknown-stack"], services, ["cve"]);
		expect(tags).toEqual(["apache", "cve", "express", "misconfig", "nginx", "nodejs", "wordpress", "wp-plugin"]);
	});

	it("infers vulnerability categories from Nuclei tags and extracts deduplicated non-HTTP host:port targets", () => {
		expect(inferNucleiCategory(["sqli"])).toBe("sqli");
		expect(inferNucleiCategory(["lfi"])).toBe("path-traversal");
		expect(inferNucleiCategory(["default-login"])).toBe("auth");
		expect(inferNucleiCategory(["exposure"])).toBe("misconfig");
		expect(inferNucleiCategory(["cve"])).toBe("nuclei");

		const services: ServiceNode[] = [
			{ host: "192.168.56.114", port: 80, protocol: "tcp", service: "http", isHttp: true, scheme: "http", technologies: [] },
			{ host: "192.168.56.114", port: 21, protocol: "tcp", service: "ftp", isHttp: false, technologies: [] },
			{ host: "192.168.56.114", port: 22, protocol: "tcp", service: "ssh", isHttp: false, technologies: [] },
			{ host: "192.168.56.114", port: 22, protocol: "tcp", service: "ssh", isHttp: false, technologies: [] },
			{ host: "::1", port: 2222, protocol: "tcp", service: "ssh", isHttp: false, technologies: [] },
		];
		expect(buildNonHttpTargets(services)).toEqual([
			"192.168.56.114:21",
			"192.168.56.114:22",
			"[::1]:2222",
		]);
	});

	it("extracts bounded, deduplicated parameterized URLs including synthesized form fields for nuclei -dast", () => {
		const mkEp = (overrides: Partial<EndpointNode> & { id: string; url: string; path: string }): EndpointNode => ({
			method: "GET",
			queryParams: [],
			formFields: [],
			headers: {},
			authRequired: false,
			attackSurfaceScore: 50,
			tags: [],
			source: "katana",
			...overrides,
		});

		const endpoints: EndpointNode[] = [
			mkEp({ id: "1", url: "http://app.local/static", path: "/static" }),
			mkEp({ id: "2", url: "http://app.local/search?q=hello", path: "/search", queryParams: ["q"] }),
			mkEp({ id: "3", url: "http://app.local/search?q=world", path: "/search", queryParams: ["q"] }),
			mkEp({ id: "4", url: "http://app.local/secret/", path: "/secret/", formFields: ["s"] }),
			mkEp({ id: "5", url: "ssh://app.local:22", path: "/", queryParams: ["x"] }),
			mkEp({ id: "6", url: "http://app.local/extra?a=1", path: "/extra", queryParams: ["a"] }),
		];

		expect(buildParameterizedDastUrls(endpoints, 2)).toEqual([
			"http://app.local/search?q=hello",
			"http://app.local/secret/?s=sample",
		]);
	});
});
