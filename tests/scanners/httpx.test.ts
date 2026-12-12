import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildAttackSurfaceGraph,
} from "@/graph/index.ts";
import {
	buildHttpxArgs,
	mergeHttpxIntoGraph,
	normalizeHttpxTechName,
	parseHttpxJsonl,
	runHttpxScan,
} from "@/scanners/index.ts";
import {
	type TargetScope,
} from "@/types/index.ts";



const TEST_SCOPE: TargetScope = {
	rawTarget: "http://192.168.56.114",
	allowedHosts: ["192.168.56.114"],
	allowedCidrs: [],
	allowedPorts: [],
	allowSubdomains: false,
};

const SAMPLE_HTTPX_JSONL = [
	JSON.stringify({
		url: "http://192.168.56.114/secret/",
		status_code: 200,
		title: "Secret Blog",
		webserver: "Apache/2.4.18 (Ubuntu)",
		content_type: "text/html",
		tech: ["WordPress:4.7.1", "PHP:7.0.33", "Apache HTTP Server", ""],
	}),
	JSON.stringify({
		input: "https://192.168.56.114/",
		status_code: 200,
		tech: ["Nginx:1.25.4"],
	}),
	JSON.stringify({ status_code: 200 }),
	"{malformed jsonl line",
].join("\n");



describe("httpx technology fingerprinting scanner", () => {
	it("normalizes tech names, builds safe args, and parses JSONL while skipping invalid lines", () => {
		expect(normalizeHttpxTechName("WordPress:4.7.1")).toBe("wordpress");
		expect(normalizeHttpxTechName("  PHP:7.0.33 ")).toBe("php");
		expect(normalizeHttpxTechName("Nginx")).toBe("nginx");

		const args = buildHttpxArgs(["http://192.168.56.114/", "http://192.168.56.114/secret/"], {
			headers: { Authorization: "Bearer tok" },
			cookies: ["sid=1"],
		});
		expect(args).toEqual([
			"httpx",
			"-tech-detect",
			"-status-code",
			"-title",
			"-json",
			"-silent",
			"-no-fallback",
			"-u",
			"http://192.168.56.114/",
			"-u",
			"http://192.168.56.114/secret/",
			"-H",
			"Authorization: Bearer tok",
			"-H",
			"Cookie: sid=1",
		]);

		const parsed = parseHttpxJsonl(SAMPLE_HTTPX_JSONL);
		expect(parsed).toHaveLength(2);
		expect(parsed[0]).toEqual({
			url: "http://192.168.56.114/secret/",
			statusCode: 200,
			title: "Secret Blog",
			webserver: "Apache/2.4.18 (Ubuntu)",
			contentType: "text/html",
			technologies: ["apache http server", "php", "wordpress"],
		});
		expect(parsed[1]?.url).toBe("https://192.168.56.114/");
		expect(parsed[1]?.technologies).toEqual(["nginx"]);
	});

	it("enforces TargetScope, degrades gracefully when httpx is missing, and handles errors", async () => {
		const emptyRes = await runHttpxScan(["ftp://192.168.56.114:21", "http://evil.example.com/"], {
			scope: TEST_SCOPE,
			whichFn: () => "/usr/local/bin/httpx",
		});
		expect(emptyRes).toEqual({ results: [], technologies: [], warnings: [], skipped: false });

		const missingBin = await runHttpxScan(["http://192.168.56.114/"], {
			scope: TEST_SCOPE,
			whichFn: () => null,
		});
		expect(missingBin.skipped).toBe(true);
		expect(missingBin.warnings[0]).toContain("httpx binary not found");

		let capturedCmd: string[] = [];
		const okRes = await runHttpxScan(
			["http://192.168.56.114/secret/", "http://192.168.56.114/secret/", "http://evil.example.com/"],
			{
				scope: TEST_SCOPE,
				whichFn: () => "/usr/local/bin/httpx",
				runCmd: (cmd) => {
					capturedCmd = cmd;
					return Promise.resolve({ exitCode: 0, stdout: SAMPLE_HTTPX_JSONL, stderr: "", timedOut: false });
				},
			},
		);
		expect(capturedCmd).toContain("http://192.168.56.114/secret/");
		expect(capturedCmd).not.toContain("http://evil.example.com/");
		expect(okRes.skipped).toBe(false);
		expect(okRes.technologies).toEqual(["apache http server", "nginx", "php", "wordpress"]);

		const nonZero = await runHttpxScan(["http://192.168.56.114/"], {
			whichFn: () => "/usr/local/bin/httpx",
			runCmd: () => Promise.resolve({ exitCode: 1, stdout: "", stderr: "boom", timedOut: false }),
		});
		expect(nonZero.results).toEqual([]);
		expect(nonZero.warnings[0]).toContain("exited with code 1");

		const thrown = await runHttpxScan(["http://192.168.56.114/"], {
			whichFn: () => "/usr/local/bin/httpx",
			runCmd: () => Promise.reject(new Error("spawn ENOENT")),
		});
		expect(thrown.results).toEqual([]);
		expect(thrown.warnings[0]).toContain("spawn ENOENT");
	});

	it("merges httpx technologies and HTTP metadata into AttackSurfaceGraph services and endpoints", () => {
		const graph = buildAttackSurfaceGraph({
			target: "http://192.168.56.114/",
			services: [
				{ host: "192.168.56.114", port: 80, protocol: "tcp", service: "http", isHttp: true, scheme: "http", technologies: ["apache"] },
				{ host: "192.168.56.114", port: 443, protocol: "tcp", service: "https", isHttp: true, scheme: "https", technologies: [] },
				{ host: "192.168.56.114", port: 22, protocol: "tcp", service: "ssh", isHttp: false, technologies: ["openssh"] },
			],
			endpoints: [
				{
					id: "GET:http://192.168.56.114/secret",
					url: "http://192.168.56.114/secret",
					method: "GET",
					path: "/secret",
					queryParams: ["s"],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 5,
					tags: [],
					source: "ffuf",
				},
				{
					id: "GET:http://192.168.56.114/",
					url: "http://192.168.56.114/",
					method: "GET",
					path: "/",
					queryParams: [],
					formFields: [],
					headers: {},
					authRequired: false,
					attackSurfaceScore: 1,
					tags: [],
					source: "katana",
				},
			],
		});

		expect(mergeHttpxIntoGraph(graph, [])).toBe(graph);

		mergeHttpxIntoGraph(graph, [
			...parseHttpxJsonl(SAMPLE_HTTPX_JSONL),
			{ url: "not-a-valid-url", technologies: ["custom-tech"] },
		]);

		const httpSvc = graph.services.find((s) => s.port === 80);
		expect(httpSvc?.technologies).toContain("wordpress");
		expect(httpSvc?.technologies).toContain("php");
		expect(httpSvc?.banner).toBe("Apache/2.4.18 (Ubuntu)");

		const httpsSvc = graph.services.find((s) => s.port === 443);
		expect(httpsSvc?.technologies).toContain("nginx");

		const secretEp = graph.endpoints.find((e) => e.path === "/secret");
		expect(secretEp?.statusCode).toBe(200);
		expect(secretEp?.pageTitle).toBe("Secret Blog");
		expect(secretEp?.contentType).toBe("text/html");
		expect(secretEp?.server).toBe("Apache/2.4.18 (Ubuntu)");
		expect(secretEp?.technologies).toEqual(["apache http server", "php", "wordpress"]);
		expect(graph.technologies).toContain("wordpress");
		expect(graph.technologies).toContain("custom-tech");
	});
});
