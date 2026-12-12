import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildNonHttpTargets,
	buildNucleiHttpTargets,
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
		expect(tags).toEqual(["apache", "cve", "exposure", "express", "misconfig", "nginx", "nodejs", "wordpress"]);
		expect(resolveNucleiTags(["WordPress:4.7.1", "PHP:7.0.33"])).toEqual(["exposure", "misconfig", "php", "wordpress"]);
		expect(resolveNucleiTags([])).toEqual([]);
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

		expect(buildNucleiHttpTargets(
			["http://app.local/", "http://tomcat.apache.org/", "ftp://app.local:21"],
			[
				mkEp({ id: "a", url: "http://app.local/index.php", path: "/index.php" }),
				mkEp({ id: "b", url: "http://app.local/secret/wp-login.php?redirect=1", path: "/secret/wp-login.php" }),
				mkEp({ id: "c", url: "http://app.local/secret/wp-includes/ID3/", path: "/secret/wp-includes/ID3/" }),
				mkEp({ id: "docs", url: "http://app.local/docs/index.html", path: "/docs/index.html" }),
				mkEp({ id: "ext", url: "http://www.apache.org/licenses", path: "/licenses" }),
				mkEp({ id: "d", url: "http://app.local/blog/posts", path: "/blog/posts" }),
				mkEp({ id: "e", url: "ssh://app.local:22", path: "/" }),
			],
			2,
			{ rawTarget: "http://app.local", allowedHosts: ["app.local"], allowedCidrs: [], allowedPorts: [], allowSubdomains: false },
		)).toEqual([
			"http://app.local/",
			"http://app.local/secret",
		]);
	});
});
