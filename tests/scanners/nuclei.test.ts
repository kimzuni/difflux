import {
	mkdir,
	mkdtemp,
	rm,
} from "node:fs/promises";
import {
	tmpdir,
} from "node:os";
import {
	join,
} from "node:path";

import {
	afterAll,
	beforeAll,
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildNonHttpTargets,
	runNucleiDastScan,
	runNucleiNetworkScan,
	runNucleiScan,
	updateNucleiTemplates,
} from "@/scanners/index.ts";
import {
	type EndpointNode,
	type ServiceNode,
} from "@/types/index.ts";



const SAMPLE_NUCLEI_JSONL = [
	JSON.stringify({
		"template-id": "nginx-version-exposure",
		"info": {
			name: "Nginx Version Disclosure",
			severity: "low",
			description: "Server header exposes nginx version.",
			remediation: "Set server_tokens off in nginx.conf.",
			tags: ["nginx", "misconfig", "exposure"],
		},
		"host": "http://app.local:8080",
		"matched-at": "http://app.local:8080/",
		"extracted-results": ["nginx/1.25.4"],
		"timestamp": "2026-12-11T00:00:00.000Z",
	}),
	JSON.stringify({
		"template-id": "custom-reflected-xss",
		"info": {
			name: "Reflected XSS in Search",
			severity: "high",
			tags: "xss,generic",
		},
		"matched-at": "http://app.local:8080/search?q=test",
		"timestamp": "2026-12-11T00:00:01.000Z",
	}),
	"{malformed jsonl line",
].join("\n");



describe("nuclei targeted scanner", () => {
	let populatedDir = "";
	let partialDir = "";
	let emptyDir = "";

	beforeAll(async () => {
		populatedDir = await mkdtemp(join(tmpdir(), "difflux-nuclei-pop-"));
		partialDir = await mkdtemp(join(tmpdir(), "difflux-nuclei-partial-"));
		emptyDir = await mkdtemp(join(tmpdir(), "difflux-nuclei-empty-"));
		await Promise.all([
			mkdir(join(populatedDir, "http")),
			mkdir(join(populatedDir, "network")),
			mkdir(join(populatedDir, "ssl")),
			mkdir(join(populatedDir, "dast")),
			mkdir(join(partialDir, "http")),
			mkdir(join(partialDir, "dast")),
		]);
	});

	afterAll(async () => {
		await rm(populatedDir, { recursive: true, force: true });
		await rm(partialDir, { recursive: true, force: true });
		await rm(emptyDir, { recursive: true, force: true });
	});

	it("invokes nuclei with -duc, dynamically mapped -tags, headers, and cookies", async () => {
		const capturedCmds: string[][] = [];
		const result = await runNucleiScan("http://app.local:8080", {
			technologies: ["nginx", "express"],
			headers: { Authorization: "Bearer tok" },
			cookies: ["sid=1"],
			templatesDir: populatedDir,
			runCmd: (cmd) => {
				capturedCmds.push(cmd);
				return Promise.resolve({
					exitCode: 0,
					stdout: SAMPLE_NUCLEI_JSONL,
					stderr: "",
					timedOut: false,
				});
			},
		});

		expect(capturedCmds).toEqual([[
			"nuclei",
			"-jsonl",
			"-silent",
			"-duc",
			"-u",
			"http://app.local:8080",
			"-tags",
			"exposure,express,misconfig,nginx,nodejs",
			"-etags",
			"wp-plugin,wp-theme,brute,bruteforce,dos,fuzz",
			"-mhe",
			"10",
			"-H",
			"Authorization: Bearer tok",
			"-H",
			"Cookie: sid=1",
		]]);
		expect(result.warnings).toEqual([]);
		expect(result.findings).toHaveLength(2);
	});

	it("bootstraps templates via nuclei -ut when templatesDir is empty or missing", async () => {
		const capturedCmds: string[][] = [];
		const logged: string[] = [];
		const log = (message: string, durationMs?: number) => logged.push(`${message}${durationMs === undefined ? "" : " (timed)"}`);
		const res = await runNucleiScan("http://app.local:8080", {
			templatesDir: emptyDir,
			log,
			runCmd: (cmd) => {
				capturedCmds.push(cmd);
				return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			},
		});
		expect(capturedCmds).toEqual([
			["nuclei", "-ut", "-silent"],
			["nuclei", "-jsonl", "-silent", "-duc", "-u", "http://app.local:8080", "-etags", "wp-plugin,wp-theme,brute,bruteforce,dos,fuzz", "-mhe", "10"],
		]);
		expect(res.warnings).toEqual([]);
		expect(logged).toEqual([
			`nuclei template update completed for ${emptyDir}: exit=0, warnings=0 (timed)`,
			"nuclei HTTP scan completed for http://app.local:8080: exit=0, findings=0, tags=[], warnings=0 (timed)",
		]);

		const missingRes = await runNucleiScan(["http://app.local:8080", "http://app.local:8081"], {
			templatesDir: join(emptyDir, "non-existent"),
			log,
			runCmd: (cmd) => {
				if (cmd.includes("-ut")) {
					return Promise.reject(new Error("offline"));
				}
				return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			},
		});
		expect(missingRes.warnings[0]).toContain("nuclei template bootstrap failed: offline");
		expect(logged.slice(2)).toEqual([
			`nuclei template update failed for ${join(emptyDir, "non-existent")}: offline (timed)`,
			"nuclei HTTP scan completed for 2 targets: exit=0, findings=0, tags=[], warnings=0 (timed)",
		]);
	});

	it("updateNucleiTemplates forces nuclei -ut and reports warnings", async () => {
		const capturedCmds: string[][] = [];
		const logged: string[] = [];
		const okWarnings = await updateNucleiTemplates({
			templatesDir: emptyDir,
			log: (message) => logged.push(message),
			runCmd: (cmd) => {
				capturedCmds.push(cmd);
				return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			},
		});
		expect(capturedCmds).toEqual([["nuclei", "-ut", "-silent"]]);
		expect(okWarnings).toEqual([]);
		expect(logged[0]).toContain("nuclei template update completed");

		const failWarnings = await updateNucleiTemplates({
			runCmd: () => Promise.reject(new Error("offline")),
		});
		expect(failWarnings[0]).toContain("nuclei template bootstrap failed: offline");
	});

	it("handles execution errors gracefully", async () => {
		const logged: string[] = [];
		const errRes = await runNucleiScan("http://app.local:8080", {
			templatesDir: populatedDir,
			runCmd: () => Promise.reject(new Error("spawn ENOENT")),
			log: (message) => logged.push(message),
		});
		expect(logged).toEqual(["nuclei HTTP scan failed for http://app.local:8080: spawn ENOENT"]);
		expect(errRes.findings).toEqual([]);
		expect(errRes.warnings[0]).toContain("spawn ENOENT");

		const nonZero = await runNucleiScan("http://app.local:8080", {
			templatesDir: populatedDir,
			runCmd: () => Promise.resolve({ exitCode: 1, stdout: "", stderr: "err", timedOut: false }),
		});
		expect(nonZero.findings).toEqual([]);
		expect(nonZero.warnings[0]).toContain("exited with code 1");
	});

	it("extracts deduplicated non-HTTP host:port targets and runs nuclei network/ssl templates", async () => {
		const services: ServiceNode[] = [
			{ host: "192.168.56.114", port: 80, protocol: "tcp", service: "http", isHttp: true, scheme: "http", technologies: [] },
			{ host: "192.168.56.114", port: 21, protocol: "tcp", service: "ftp", isHttp: false, technologies: [] },
			{ host: "192.168.56.114", port: 22, protocol: "tcp", service: "ssh", isHttp: false, technologies: ["openssh"] },
			{ host: "192.168.56.114", port: 22, protocol: "tcp", service: "ssh", isHttp: false, technologies: [] },
			{ host: "::1", port: 2222, protocol: "tcp", service: "ssh", isHttp: false, technologies: [] },
		];

		expect(buildNonHttpTargets(services)).toEqual([
			"192.168.56.114:21",
			"192.168.56.114:22",
			"[::1]:2222",
		]);

		let skippedCalled = false;
		const emptyRes = await runNucleiNetworkScan([services[0]!], {
			templatesDir: populatedDir,
			runCmd: () => {
				skippedCalled = true;
				return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			},
		});
		expect(skippedCalled).toBe(false);
		expect(emptyRes.findings).toEqual([]);
		expect(emptyRes.tags).toEqual(["network", "ssl"]);

		const capturedCmds: string[][] = [];
		const netRes = await runNucleiNetworkScan(services.slice(0, 3), {
			templatesDir: populatedDir,
			runCmd: (cmd) => {
				capturedCmds.push(cmd);
				const stdout = cmd.includes("192.168.56.114:22")
					? JSON.stringify({
							"template-id": "openssh-detect",
							"info": {
								name: "OpenSSH Service Detection",
								severity: "info",
								description: "OpenSSH banner detected over TCP.",
								tags: ["network", "ssh", "exposure"],
							},
							"host": "192.168.56.114:22",
							"matched-at": "192.168.56.114:22",
							"extracted-results": ["SSH-2.0-OpenSSH_8.9p1"],
						})
					: JSON.stringify({
							"template-id": "deprecated-tls",
							"info": {
								name: "Deprecated TLS 1.0 Supported",
								severity: "medium",
								tags: ["ssl", "tls", "misconfig"],
							},
							"matched-at": "192.168.56.114:21",
						});
				return Promise.resolve({ exitCode: 0, stdout, stderr: "", timedOut: false });
			},
		});

		expect(capturedCmds).toEqual([
			["nuclei", "-jsonl", "-silent", "-duc", "-nh", "-t", "network/", "-t", "ssl/", "-tags", "ftp,ssl", "-etags", "brute,bruteforce", "-mhe", "10", "-u", "192.168.56.114:21"],
			["nuclei", "-jsonl", "-silent", "-duc", "-nh", "-t", "network/", "-tags", "ssh", "-etags", "brute,bruteforce", "-mhe", "10", "-u", "192.168.56.114:22"],
		]);
		expect(netRes.warnings).toEqual([]);
		expect(netRes.findings).toHaveLength(2);
		expect(netRes.findings[0]?.endpointUrl).toBe("192.168.56.114:21");
		expect(netRes.findings[0]?.severity).toBe("medium");
		expect(netRes.findings[1]?.endpointUrl).toBe("192.168.56.114:22");
		expect(netRes.findings[1]?.category).toBe("misconfig");
		expect(netRes.findings[1]?.source).toBe("nuclei");

		const repairCmds: string[][] = [];
		const offlineNetRes = await runNucleiNetworkScan(services.slice(1, 3), {
			templatesDir: partialDir,
			runCmd: (cmd) => {
				repairCmds.push(cmd);
				return Promise.reject(new Error("offline"));
			},
		});
		expect(repairCmds).toEqual([["nuclei", "-ut", "-silent"]]);
		expect(offlineNetRes.findings).toEqual([]);
		expect(offlineNetRes.warnings).toEqual(["nuclei template bootstrap failed: offline"]);
	});

	it("runs nuclei -dast against parameterized endpoints and skips when no parameters exist", async () => {
		const bareEp: EndpointNode = {
			id: "GET:http://app.local/",
			url: "http://app.local/",
			method: "GET",
			path: "/",
			queryParams: [],
			formFields: [],
			headers: {},
			authRequired: false,
			attackSurfaceScore: 1,
			tags: [],
			source: "nmap",
		};
		let skippedCalled = false;
		const skipLogs: string[] = [];
		const emptyRes = await runNucleiDastScan([bareEp], {
			templatesDir: populatedDir,
			log: (message) => skipLogs.push(message),
			runCmd: () => {
				skippedCalled = true;
				return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			},
		});
		expect(skippedCalled).toBe(false);
		expect(emptyRes.findings).toEqual([]);
		expect(emptyRes.tags).toEqual(["dast"]);
		expect(skipLogs).toEqual(["skipped nuclei DAST scan (0 parameterized URLs)"]);
		expect((await runNucleiNetworkScan([], { log: (message) => skipLogs.push(message) })).findings).toEqual([]);
		expect(skipLogs[1]).toBe("skipped nuclei network/ssl scan (0 non-HTTP services)");

		const paramEp: EndpointNode = {
			...bareEp,
			id: "GET:http://app.local/secret",
			url: "http://app.local/secret",
			path: "/secret",
			formFields: ["s"],
			source: "katana",
		};
		const paramEp2: EndpointNode = {
			...bareEp,
			id: "GET:http://app.local/search",
			url: "http://app.local/search?q=hello",
			path: "/search",
			queryParams: ["q"],
			source: "katana",
		};
		let capturedCmd: string[] = [];
		const dastJsonl = [
			JSON.stringify({
				"template-id": "dast-sqli-error",
				"info": { name: "DAST SQL Injection", severity: "high", tags: ["dast", "sqli"] },
				"matched-at": "http://app.local/secret?s=sample%27",
			}),
			JSON.stringify({
				"template-id": "dast-xss-reflected",
				"info": { name: "DAST Reflected XSS", severity: "medium", tags: ["dast", "xss"] },
				"matched-at": "http://app.local/search?q=probe",
			}),
		].join("\n");
		const dastRes = await runNucleiDastScan([bareEp, paramEp, paramEp2], {
			templatesDir: populatedDir,
			headers: { "X-Test": "1" },
			cookies: ["sid=abc"],
			runCmd: (cmd) => {
				capturedCmd = cmd;
				return Promise.resolve({ exitCode: 0, stdout: dastJsonl, stderr: "", timedOut: false });
			},
		});
		expect(capturedCmd).toEqual([
			"nuclei",
			"-jsonl",
			"-silent",
			"-duc",
			"-dast",
			"-u",
			"http://app.local/secret?s=sample",
			"-u",
			"http://app.local/search?q=hello",
			"-H",
			"X-Test: 1",
			"-H",
			"Cookie: sid=abc",
		]);
		expect(dastRes.findings).toHaveLength(2);
		expect(dastRes.findings[0]?.category).toBe("sqli");
		expect(dastRes.findings[1]?.category).toBe("xss");
	});
});
