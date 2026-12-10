import {
	describe,
	expect,
	it,
} from "bun:test";

import {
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
});
