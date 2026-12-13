import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	getUsageText,
	parseCliArgs,
} from "@/cli/index.ts";



describe("CLI argument parsing", () => {
	it("parses scan subcommand with all supported flags", () => {
		const parsed = parseCliArgs([
			"scan",
			"--target",
			"http://localhost:8080",
			"--no-ai",
			"--no-fuzz",
			"--wordlist",
			"./custom-wordlist.txt",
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
			"--http-timeout",
			"15000",
			"--scanner-timeout",
			"180000",
			"--llm-timeout",
			"240000",
			"--verbose",
			"--no-color",
			"--show-all",
		]);

		expect(parsed.command).toBe("scan");
		expect(parsed.targets).toEqual(["http://localhost:8080"]);
		expect(parsed.noAi).toBe(true);
		expect(parsed.noProbePolicy).toBe(false);
		expect(parseCliArgs(["scan", "-t", "http://localhost", "--no-probe-policy"]).noProbePolicy).toBe(true);
		expect(parseCliArgs(["verify", "-t", "http://localhost", "--no-probe-policy"]).noProbePolicy).toBe(true);
		expect(parsed.noFuzz).toBe(true);
		expect(parsed.wordlistPath).toBe("./custom-wordlist.txt");
		expect(parsed.outputDir).toBe("./out");
		expect(parsed.cookies).toEqual(["sid=123", "theme=dark"]);
		expect(parsed.headers).toEqual({
			"Authorization": "Bearer token123",
			"X-Custom": "value",
		});
		expect(parsed.concurrency).toBe(8);
		expect(parsed.timeoutMs).toBe(15000);
		expect(parsed.scannerTimeoutMs).toBe(180000);
		expect(parsed.llmTimeoutMs).toBe(240000);
		expect(parsed.outputMode).toBe("verbose");
		expect(parsed.noColor).toBe(true);
		expect(parsed.showAll).toBe(true);
		expect(parsed.nmap).toEqual({ mode: "top-ports", topPorts: 1000 });
	});

	it("parses short aliases for request, scan, verify, and report flags", () => {
		const scan = parseCliArgs([
			"scan",
			"-t",
			"http://localhost",
			"-H",
			"X-A: 1",
			"-b",
			"sid=abc",
			"-c",
			"9",
			"-w",
			"./list.txt",
			"-p",
			"80,443",
			"-a",
		]);
		expect(scan.headers).toEqual({ "X-A": "1" });
		expect(scan.cookies).toEqual(["sid=abc"]);
		expect(scan.concurrency).toBe(9);
		expect(scan.wordlistPath).toBe("./list.txt");
		expect(scan.nmap).toEqual({ mode: "custom", ports: "80,443" });
		expect(scan.showAll).toBe(true);

		const verify = parseCliArgs(["verify", "-g", "./out/graph.json"]);
		expect(verify.graphPath).toBe("./out/graph.json");

		const reportList = parseCliArgs(["report", "-l"]);
		expect(reportList.reportList).toBe(true);
		const reportDiff = parseCliArgs(["report", "-d", "run_1", "run_2", "-a"]);
		expect(reportDiff.reportDiff).toEqual(["run_1", "run_2"]);
		expect(reportDiff.showAll).toBe(true);
	});

	it("parses short -v/-q output flags and rejects --verbose with --quiet", () => {
		expect(parseCliArgs(["-v"]).command).toBe("version");

		const scanVerbose = parseCliArgs(["scan", "-t", "http://localhost", "-v"]);
		expect(scanVerbose.command).toBe("scan");
		expect(scanVerbose.outputMode).toBe("verbose");
		expect(scanVerbose.noColor).toBe(false);

		const scanQuiet = parseCliArgs(["scan", "-t", "http://localhost", "-q", "--no-color"]);
		expect(scanQuiet.outputMode).toBe("quiet");
		expect(scanQuiet.noColor).toBe(true);

		const verifyVerbose = parseCliArgs(["verify", "-t", "http://localhost", "-v"]);
		expect(verifyVerbose.outputMode).toBe("verbose");

		const verifyQuiet = parseCliArgs(["verify", "-t", "http://localhost", "-q"]);
		expect(verifyQuiet.outputMode).toBe("quiet");

		expect(() => parseCliArgs(["scan", "-t", "http://localhost", "--verbose", "--quiet"])).toThrow("mutually exclusive");
		expect(() => parseCliArgs(["verify", "-t", "http://localhost", "-v", "-q"])).toThrow("mutually exclusive");

		const cidrScan = parseCliArgs(["scan", "-t", "192.168.56.114/24"]);
		expect(cidrScan.command).toBe("scan");
		expect(cidrScan.targets).toEqual(["192.168.56.0/24"]);
		expect(() => parseCliArgs(["scan", "-t", "192.168.0.0/23"])).toThrow(/too broad/i);
		expect(() => parseCliArgs(["verify", "-t", "192.168.56.0/24"])).toThrow(/only supported by the 'scan'/);
	});

	it("parses scan nmap port options and rejects mutually exclusive or invalid combinations", () => {
		expect(parseCliArgs(["scan", "-t", "http://localhost", "--top-ports"]).nmap).toEqual({
			mode: "top-ports",
			topPorts: 1000,
		});
		expect(parseCliArgs(["scan", "-t", "http://localhost", "--top-ports", "200"]).nmap).toEqual({
			mode: "top-ports",
			topPorts: 200,
		});
		expect(parseCliArgs(["scan", "-t", "http://localhost", "--full-ports"]).nmap).toEqual({
			mode: "full",
		});
		expect(parseCliArgs(["scan", "-t", "http://localhost", "--ports", "80,443,8080"]).nmap).toEqual({
			mode: "custom",
			ports: "80,443,8080",
		});
		expect(parseCliArgs(["scan", "-t", "http://localhost", "--skip-nmap"]).nmap).toEqual({
			mode: "skip",
		});

		expect(() => parseCliArgs(["scan", "-t", "http://localhost", "--top-ports", "70000"])).toThrow("65535");
		expect(() => parseCliArgs(["scan", "-t", "http://localhost", "--ports", "   "])).toThrow("Invalid --ports");
		expect(() => parseCliArgs(["scan", "-t", "http://localhost", "--ports", "-p-"])).toThrow("Invalid --ports");
		expect(() => parseCliArgs(["scan", "-t", "http://localhost", "--full-ports", "--skip-nmap"])).toThrow("mutually exclusive");
		expect(() => parseCliArgs(["scan", "-t", "http://localhost", "--top-ports", "100", "--ports", "80"])).toThrow("mutually exclusive");
	});

	it("parses verify, doctor, help, and version subcommands", () => {
		const verifyParsed = parseCliArgs([
			"verify",
			"-t",
			"http://127.0.0.1:3000",
			"--graph",
			"./out/graph.json",
		]);
		expect(verifyParsed.command).toBe("verify");
		expect(verifyParsed.targets).toEqual(["http://127.0.0.1:3000"]);
		expect(verifyParsed.graphPath).toBe("./out/graph.json");

		const cacheDefault = parseCliArgs(["scan", "-t", "10.0.0.5"]);
		expect(cacheDefault.noCache).toBe(false);
		expect(cacheDefault.cacheTtlMs).toBe(3_600_000);
		const cacheCustom = parseCliArgs(["scan", "-t", "10.0.0.5", "--no-cache", "--cache-ttl", "0"]);
		expect(cacheCustom.noCache).toBe(true);
		expect(cacheCustom.cacheTtlMs).toBe(0);
		expect(parseCliArgs(["verify", "-t", "10.0.0.5"]).cacheTtlMs).toBeUndefined();

		const verifyGraphParsed = parseCliArgs(["verify", "--graph", "./difflux-output/graph.json", "-o", "./out", "--no-ai"]);
		expect(verifyGraphParsed.command).toBe("verify");
		expect(verifyGraphParsed.targets).toEqual([]);
		expect(verifyGraphParsed.graphPath).toBe("./difflux-output/graph.json");
		expect(verifyGraphParsed.outputDir).toBe("./out");
		expect(verifyGraphParsed.noAi).toBe(true);

		const verifyGraphDefault = parseCliArgs(["verify", "--graph"]);
		expect(verifyGraphDefault.graphPath).toBe("difflux-output/graph.json");

		const updateParsed = parseCliArgs(["update", "--templates"]);
		expect(updateParsed.command).toBe("update");
		expect(updateParsed.updateTemplates).toBe(true);
		expect(() => parseCliArgs(["update"])).toThrow("--templates");
		const updateHelp = parseCliArgs(["update", "--help"]);
		expect(updateHelp.helpText).toContain("--templates");

		const scanUpdate = parseCliArgs(["scan", "-t", "10.0.0.5", "--update", "template"]);
		expect(scanUpdate.updateTemplates).toBe(true);
		expect(parseCliArgs(["scan", "-t", "10.0.0.5", "--update", "templates"]).updateTemplates).toBe(true);
		expect(parseCliArgs(["scan", "-t", "10.0.0.5"]).updateTemplates).toBe(false);
		expect(() => parseCliArgs(["scan", "-t", "10.0.0.5", "--update", "wordlist"])).toThrow("Unknown --update target");

		const reportParsed = parseCliArgs(["report", "run_1", "-o", "./saved", "--show-all", "--no-color"]);
		expect(reportParsed.command).toBe("report");
		expect(reportParsed.reportRun).toBe("run_1");
		expect(reportParsed.outputDir).toBe("./saved");
		expect(reportParsed.showAll).toBe(true);
		expect(reportParsed.noColor).toBe(true);

		const reportList = parseCliArgs(["report", "--list"]);
		expect(reportList.reportList).toBe(true);

		const reportDiff = parseCliArgs(["report", "--diff", "run_1", "run_2"]);
		expect(reportDiff.reportDiff).toEqual(["run_1", "run_2"]);

		const doctorParsed = parseCliArgs(["doctor", "--http-timeout", "3000"]);
		expect(doctorParsed.command).toBe("doctor");
		expect(doctorParsed.timeoutMs).toBe(3000);

		const modelsParsed = parseCliArgs(["models", "--http-timeout", "4000"]);
		expect(modelsParsed.command).toBe("models");
		expect(modelsParsed.timeoutMs).toBe(4000);

		expect(parseCliArgs([]).command).toBe("help");
		expect(parseCliArgs(["--help"]).command).toBe("help");
		expect(parseCliArgs(["help"]).command).toBe("help");

		const scanHelp = parseCliArgs(["scan", "--help"]);
		expect(scanHelp.command).toBe("help");
		expect(scanHelp.helpText).toContain("--top-ports");
		expect(scanHelp.helpText).toContain("--skip-nmap");
		expect(scanHelp.helpText).toContain("--no-fuzz");
		expect(scanHelp.helpText).toContain("--wordlist");
		expect(scanHelp.helpText).toContain("--verbose");
		expect(scanHelp.helpText).toContain("--quiet");
		expect(scanHelp.helpText).toContain("--no-color");

		const verifyHelp = parseCliArgs(["verify", "--help"]);
		expect(verifyHelp.command).toBe("help");
		expect(verifyHelp.helpText).toContain("--graph");
		expect(verifyHelp.helpText).toContain("--verbose");
		expect(verifyHelp.helpText).toContain("--quiet");
		expect(verifyHelp.helpText).toContain("--no-color");
		expect(verifyHelp.helpText).not.toContain("--top-ports");

		const doctorHelp = parseCliArgs(["help", "doctor"]);
		expect(doctorHelp.command).toBe("help");
		expect(doctorHelp.helpText).toContain("--http-timeout");
		expect(doctorHelp.helpText).not.toContain("--no-ai");

		const modelsHelp = parseCliArgs(["models", "--help"]);
		expect(modelsHelp.command).toBe("help");
		expect(modelsHelp.helpText).toContain("--http-timeout");

		expect(parseCliArgs(["--version"]).command).toBe("version");
		expect(getUsageText()).toContain("difflux");
		expect(getUsageText("scan")).toContain("--full-ports");
		expect(getUsageText("models")).toContain("--http-timeout");
	});

	it("throws on missing target, unknown flags, invalid numbers, or malformed headers", () => {
		expect(() => parseCliArgs(["scan"])).toThrow("--target");
		expect(() => parseCliArgs(["verify"])).toThrow("--target");
		expect(() => parseCliArgs(["verify", "--graph", "   "])).toThrow("Expected non-empty path for graph file");
		expect(() => parseCliArgs(["scan", "-t", "10.0.0.5", "--use-cache"])).toThrow(/unknown option/i);
		for (const ttl of ["-1", "1.5", "abc", " "]) expect(() => parseCliArgs(["scan", "-t", "10.0.0.5", "--cache-ttl", ttl])).toThrow("--cache-ttl");
		expect(() => parseCliArgs(["report", "--list", "--diff", "r1"])).toThrow("mutually exclusive");
		expect(() => parseCliArgs(["report", "--diff", "r1", "r2", "r3"])).toThrow("at most two");
		expect(() => parseCliArgs(["unknown"])).toThrow(/unknown command/i);
		expect(() => parseCliArgs(["--models"])).toThrow(/unknown option/i);
		expect(() => parseCliArgs(["doctor", "--models"])).toThrow(/unknown option/i);
		expect(() => parseCliArgs(["doctor", "--bad-flag"])).toThrow(/unknown option/i);
		expect(() => parseCliArgs(["doctor", "--no-ai"])).toThrow(/unknown option/i);
		expect(() => parseCliArgs(["doctor", "--output", "./out"])).toThrow(/unknown option/i);
		expect(() => parseCliArgs(["verify", "-t", "http://localhost", "--top-ports"])).toThrow(/unknown option/i);
		expect(() => parseCliArgs(["scan", "-t", "http://localhost", "--concurrency", "0"])).toThrow(/positive integer/i);
		expect(() => parseCliArgs(["scan", "-t", "http://localhost", "--concurrency", "abc"])).toThrow(/positive integer/i);
		expect(() => parseCliArgs(["scan", "--target", "http://localhost", "--header", "InvalidHeader"])).toThrow("Invalid --header");
		expect(() => parseCliArgs(["scan", "--target", "http://localhost", "--header", "   : value"])).toThrow("Invalid --header key");
	});
});
