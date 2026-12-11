import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildScanConfig,
	buildTargetScopeFromInput,
	parseCliArgs,
} from "@/cli/index.ts";



describe("CLI config builders", () => {
	it("builds strict TargetScope from raw host or URL input", () => {
		const withPort = buildTargetScopeFromInput("http://localhost:8080/path");
		expect(withPort.allowedHosts).toEqual(["localhost"]);
		expect(withPort.allowedPorts).toEqual([8080]);
		expect(withPort.allowSubdomains).toBe(false);

		const bareHost = buildTargetScopeFromInput("app.local");
		expect(bareHost.allowedHosts).toEqual(["app.local"]);
		expect(bareHost.allowedPorts).toEqual([]);
	});

	it("builds ScanConfig for both deterministic fallback and AI-hybrid modes", () => {
		const parsed = parseCliArgs(["scan", "--target", "http://localhost:8080"]);
		const config = buildScanConfig(parsed, {});
		expect(config.noAi).toBe(true);
		expect(config.scope.allowedHosts).toEqual(["localhost"]);
		expect(config.scope.allowedPorts).toEqual([8080]);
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
			nmap: { mode: "top-ports", topPorts: 1000 },
		})).toThrow("Target is required");
	});
});
