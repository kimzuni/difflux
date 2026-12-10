import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildScanConfig,
	formatDoctorReport,
	parseCliArgs,
	runDoctor,
} from "@/cli/index.ts";



describe("CLI argument parsing", () => {
	it("parses scan subcommand with all supported flags", () => {
		const parsed = parseCliArgs([
			"scan",
			"--target",
			"http://localhost:8080",
			"--no-ai",
			"--output",
			"./out",
			"--cookie",
			"sid=123",
			"--cookie=theme=dark",
			"--header",
			"Authorization: Bearer token123",
			"--header=X-Custom: value",
			"--concurrency",
			"8",
			"--timeout",
			"15000",
		]);

		expect(parsed.command).toBe("scan");
		expect(parsed.target).toBe("http://localhost:8080");
		expect(parsed.noAi).toBe(true);
		expect(parsed.outputDir).toBe("./out");
		expect(parsed.cookies).toEqual(["sid=123", "theme=dark"]);
		expect(parsed.headers).toEqual({
			"Authorization": "Bearer token123",
			"X-Custom": "value",
		});
		expect(parsed.concurrency).toBe(8);
		expect(parsed.timeoutMs).toBe(15000);
	});

	it("parses verify and doctor subcommands", () => {
		const verifyParsed = parseCliArgs([
			"verify",
			"-t",
			"http://127.0.0.1:3000",
			"--template",
			"./templates/poc.yaml",
		]);
		expect(verifyParsed.command).toBe("verify");
		expect(verifyParsed.target).toBe("http://127.0.0.1:3000");
		expect(verifyParsed.templatePath).toBe("./templates/poc.yaml");

		const doctorParsed = parseCliArgs(["doctor", "--timeout", "3000"]);
		expect(doctorParsed.command).toBe("doctor");
		expect(doctorParsed.timeoutMs).toBe(3000);
	});

	it("returns help when no args or --help is provided", () => {
		expect(parseCliArgs([]).command).toBe("help");
		expect(parseCliArgs(["--help"]).command).toBe("help");
		expect(parseCliArgs(["scan", "--help"]).command).toBe("help");
	});

	it("throws on missing target, unknown flags, or invalid numbers", () => {
		expect(() => parseCliArgs(["scan"])).toThrow("--target");
		expect(() => parseCliArgs(["unknown"])).toThrow(/unknown command/i);
		expect(() => parseCliArgs(["doctor", "--bad-flag"])).toThrow(/unknown option/i);
		expect(() => parseCliArgs(["doctor", "--concurrency", "0"])).toThrow(/positive integer/i);
		expect(() => parseCliArgs(["scan", "--target", "http://localhost", "--header", "InvalidHeader"])).toThrow("Invalid --header");
	});

	it("builds ScanConfig with fallback to deterministic mode when LLM_BASE_URL is absent", () => {
		const parsed = parseCliArgs(["scan", "--target", "http://localhost:8080"]);
		const config = buildScanConfig(parsed, {});
		expect(config.noAi).toBe(true);
		expect(config.scope.allowedHosts).toEqual(["localhost"]);
		expect(config.scope.allowedPorts).toEqual([8080]);
		expect(config.llm).toBeUndefined();
	});
});

describe("doctor command", () => {
	it("reports binary status and reachable LLM endpoint", async () => {
		const report = await runDoctor(2000, {
			which: (bin) => `/usr/bin/${bin}`,
			getBinaryVersion: (bin) => Promise.resolve(`${bin} 1.0.0`),
			fetchFn: (url) => {
				expect(url).toBe("http://localhost:11434/v1/models");
				return Promise.resolve(new Response("{\"data\":[]}", { status: 200 }));
			},
			env: {
				LLM_BASE_URL: "http://localhost:11434",
				LLM_MODEL: "llama3",
			},
		});

		expect(report.allBinariesAvailable).toBe(true);
		expect(report.binaries).toHaveLength(3);
		expect(report.llm.configured).toBe(true);
		expect(report.llm.reachable).toBe(true);

		const text = Bun.stripANSI(formatDoctorReport(report));
		expect(text).toContain("[OK]   nmap");
		expect(text).toContain("[OK]   Reachable");
	});

	it("handles missing binaries and unconfigured LLM cleanly", async () => {
		const report = await runDoctor(2000, {
			which: (bin) => (bin === "nmap" ? "/usr/bin/nmap" : null),
			getBinaryVersion: () => Promise.resolve("Nmap 7.95"),
			env: {},
		});

		expect(report.allBinariesAvailable).toBe(false);
		expect(report.binaries.find((b) => b.name === "nmap")?.available).toBe(true);
		expect(report.binaries.find((b) => b.name === "katana")?.available).toBe(false);
		expect(report.llm.configured).toBe(false);
		expect(report.llm.reachable).toBe(false);
	});
});
