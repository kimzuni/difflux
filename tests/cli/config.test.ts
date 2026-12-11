import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildScanConfig,
	buildTargetScopeFromInput,
	normalizeTargetUrl,
	parseCliArgs,
} from "@/cli/index.ts";
import {
	assertInScope,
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
	});

	it("builds ScanConfig that passes assertInScope for protocol-less IP and IP:port targets", () => {
		const ipConfig = buildScanConfig(parseCliArgs(["scan", "--target", "127.0.0.1:8080"]), {});
		expect(ipConfig.target).toBe("http://127.0.0.1:8080");
		expect(assertInScope(ipConfig.target, ipConfig.scope).toString()).toBe("http://127.0.0.1:8080/");

		const bareIpConfig = buildScanConfig(parseCliArgs(["scan", "--target", "127.0.0.1"]), {});
		expect(bareIpConfig.target).toBe("http://127.0.0.1");
		expect(assertInScope(bareIpConfig.target, bareIpConfig.scope).hostname).toBe("127.0.0.1");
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
		expect(config.scannerTimeoutMs).toBe(120000);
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

		expect(() => buildScanConfig({
			command: "scan",
			noAi: true,
			outputDir: "./out",
			cookies: [],
			headers: {},
			concurrency: 1,
			timeoutMs: 1000,
			scannerTimeoutMs: 120000,
			llmTimeoutMs: 120000,
			outputMode: "default",
			noColor: false,
			nmap: { mode: "top-ports", topPorts: 1000 },
		})).toThrow("Target is required");
	});
});
