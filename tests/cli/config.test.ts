import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildScanConfig,
	buildTargetScopeFromInput,
	normalizeTargetInput,
	normalizeTargetUrl,
	parseCliArgs,
	resolveTargetWithGraph,
} from "@/cli/index.ts";
import {
	buildAttackSurfaceGraph,
} from "@/graph/index.ts";
import {
	toTargetBaseUrl,
} from "@/utils/index.ts";
import {
	assertInScope,
	ScopeViolationError,
} from "@/verifier/index.ts";



describe("CLI config builders", () => {
	it("normalizes bare host, IP, and IP:port targets while preserving explicit schemes", () => {
		expect(normalizeTargetUrl("192.168.0.10")).toBe("http://192.168.0.10");
		expect(normalizeTargetUrl("192.168.0.10:8080")).toBe("http://192.168.0.10:8080");
		expect(normalizeTargetUrl("example.com/api")).toBe("http://example.com/api");
		expect(normalizeTargetUrl("https://example.com")).toBe("https://example.com");
	});

	it("builds strict TargetScope from raw host, IP, IP:port, or URL input", () => {
		const withPort = buildTargetScopeFromInput("192.168.0.10:8080");
		expect(withPort.allowedHosts).toEqual(["192.168.0.10"]);
		expect(withPort.allowedPorts).toEqual([8080]);
		expect(withPort.allowSubdomains).toBe(false);

		const bareHost = buildTargetScopeFromInput("app.local");
		expect(bareHost.allowedHosts).toEqual(["app.local"]);
		expect(bareHost.allowedPorts).toEqual([]);
		expect(bareHost.relaxPolicy).toBeUndefined();
	});

	it("sets relaxPolicy on the scope when --no-probe-policy is passed", () => {
		expect(buildTargetScopeFromInput("192.168.56.130:8080", true).relaxPolicy).toBe(true);
		expect(buildTargetScopeFromInput("app.example.com", true).relaxPolicy).toBe(true);
		expect(buildTargetScopeFromInput("10.0.0.0/24", true).relaxPolicy).toBe(true);

		const relaxed = buildScanConfig(parseCliArgs(["scan", "--target", "192.168.56.130", "--no-probe-policy"]), {});
		expect(relaxed.scope.relaxPolicy).toBe(true);
		const strict = buildScanConfig(parseCliArgs(["scan", "--target", "192.168.56.130"]), {});
		expect(strict.scope.relaxPolicy).toBeUndefined();
	});

	it("builds protocol-less ScanConfig targets that still resolve to in-scope base URLs", () => {
		const ipConfig = buildScanConfig(parseCliArgs(["scan", "--target", "127.0.0.1:8080"]), {});
		expect(ipConfig.target).toBe("127.0.0.1:8080");
		expect(assertInScope(toTargetBaseUrl(ipConfig.target), ipConfig.scope).toString()).toBe("http://127.0.0.1:8080/");

		const bareIpConfig = buildScanConfig(parseCliArgs(["scan", "--target", "127.0.0.1"]), {});
		expect(bareIpConfig.target).toBe("127.0.0.1");
		expect(assertInScope(toTargetBaseUrl(bareIpConfig.target), bareIpConfig.scope).hostname).toBe("127.0.0.1");

		// An explicit scheme is dropped but encoded as its default port; the base URL re-infers https from :443.
		expect(normalizeTargetInput("https://example.com").target).toBe("example.com:443");
		expect(toTargetBaseUrl("example.com:443")).toBe("https://example.com/");
		expect(normalizeTargetInput("http://example.com:8080").target).toBe("example.com:8080");

		const normalizedCidr = normalizeTargetInput("192.168.56.114/24");
		expect(normalizedCidr.kind).toBe("cidr");
		expect(normalizedCidr.target).toBe("192.168.56.0/24");

		const normalizedPathUrl = normalizeTargetInput("192.168.56.114/secret");
		expect(normalizedPathUrl).toEqual({
			kind: "url",
			target: "192.168.56.114/secret",
			rawTarget: "192.168.56.114/secret",
		});

		const cidrConfig = buildScanConfig(parseCliArgs(["scan", "--target", "192.168.56.0/24"]), {});
		expect(cidrConfig.target).toBe("192.168.56.0/24");
		expect(cidrConfig.targetCidr).toBe("192.168.56.0/24");
		expect(cidrConfig.scope.allowedHosts).toEqual([]);
		expect(cidrConfig.scope.allowedCidrs).toEqual(["192.168.56.0/24"]);
		expect(assertInScope("http://192.168.56.114/secret", cidrConfig.scope).hostname).toBe("192.168.56.114");
		expect(() => assertInScope("http://192.168.57.1/", cidrConfig.scope)).toThrow(ScopeViolationError);
	});

	it("builds ScanConfig for both deterministic fallback and AI-hybrid modes", () => {
		const parsed = parseCliArgs(["scan", "--target", "http://localhost:8080", "--no-fuzz", "--wordlist", "./wl.txt", "-v", "--no-color"]);
		const config = buildScanConfig(parsed, {});
		expect(config.noAi).toBe(true);
		expect(config.noFuzz).toBe(true);
		expect(config.wordlistPath).toBe("./wl.txt");
		expect(config.outputMode).toBe("verbose");
		expect(config.noColor).toBe(true);
		expect(config.scope.allowedHosts).toEqual(["localhost"]);
		expect(config.scope.allowedPorts).toEqual([8080]);
		expect(config.scannerTimeoutMs).toBeUndefined();
		expect(buildScanConfig(parseCliArgs(["scan", "--target", "http://localhost:8080", "--scanner-timeout", "5000"]), {}).scannerTimeoutMs).toBe(5000);
		expect(config.llmTimeoutMs).toBe(120000);
		expect(config.nmap).toEqual({ mode: "top-ports", topPorts: 1000 });
		expect(config.llm).toBeUndefined();

		const aiConfig = buildScanConfig(parsed, {
			LLM_BASE_URL: "http://localhost:11434",
			LLM_API_KEY: "sk-test",
			LLM_MODEL: "llama3",
		});
		expect(aiConfig.noAi).toBe(false);
		expect(aiConfig.llm).toEqual({
			baseUrl: "http://localhost:11434",
			apiKey: "sk-test",
			model: "llama3",
		});

		const base = {
			command: "scan" as const,
			targets: [] as string[],
			noAi: true,
			outputDir: "./out",
			cookies: [],
			headers: {},
			concurrency: 1,
			timeoutMs: 1000,
			scannerTimeoutMs: 120000,
			llmTimeoutMs: 120000,
			outputMode: "default" as const,
			noColor: false,
			showAll: false,
			nmap: { mode: "top-ports" as const, topPorts: 1000 },
		};
		expect(() => buildScanConfig(base)).toThrow("Exactly one target is required to build ScanConfig (got 0)");
		expect(() => buildScanConfig({ ...base, targets: ["1.1.1.1", "2.2.2.2"] })).toThrow("(got 2)");
	});

	it("restores target from graph.json when omitted and rejects mismatched explicit --target", () => {
		const urlGraph = buildAttackSurfaceGraph({ target: "http://192.168.56.114/" });
		expect(resolveTargetWithGraph(undefined, urlGraph)).toBe("http://192.168.56.114/");
		expect(resolveTargetWithGraph("192.168.56.114", urlGraph)).toBe("192.168.56.114");
		expect(() => resolveTargetWithGraph("192.168.56.200", urlGraph)).toThrow("Target mismatch");

		const pathGraph = buildAttackSurfaceGraph({ target: "http://192.168.56.114/app/" });
		expect(resolveTargetWithGraph("http://192.168.56.114/app", pathGraph)).toBe("http://192.168.56.114/app");

		const cidrGraph = buildAttackSurfaceGraph({ target: "192.168.56.0/24" });
		expect(resolveTargetWithGraph(undefined, cidrGraph)).toBe("192.168.56.0/24");
		expect(resolveTargetWithGraph("192.168.56.0/24", cidrGraph)).toBe("192.168.56.0/24");
		expect(() => resolveTargetWithGraph("192.168.57.0/24", cidrGraph)).toThrow("Target mismatch");
	});
});
