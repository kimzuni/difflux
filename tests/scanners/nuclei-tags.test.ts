import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildNonHttpTargets,
	inferNucleiCategory,
	resolveNucleiTags,
} from "@/scanners/index.ts";
import {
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
});
