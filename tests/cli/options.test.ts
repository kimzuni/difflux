import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	collectCookies,
	collectHeaders,
	createDefaultOptions,
	parsePortSpec,
	parsePositiveInt,
	parseScanTarget,
	parseTopPorts,
	parseVerifyTarget,
	parseWordlistPath,
	resolveNmapConfig,
	resolveOutputMode,
} from "@/cli/index.ts";



describe("CLI option parsers and normalizers", () => {
	it("creates default options for a given CLI command", () => {
		const defaults = createDefaultOptions("scan");
		expect(defaults.command).toBe("scan");
		expect(defaults.targets).toEqual([]);
		expect(defaults.noAi).toBe(false);
		expect(defaults.outputMode).toBe("default");
		expect(defaults.noColor).toBe(false);
		expect(defaults.nmap).toEqual({ mode: "top-ports", topPorts: 1000 });
	});

	it("resolves output modes and rejects conflicting --verbose and --quiet flags", () => {
		expect(resolveOutputMode({})).toBe("default");
		expect(resolveOutputMode({ verbose: true })).toBe("verbose");
		expect(resolveOutputMode({ quiet: true })).toBe("quiet");
		expect(() => resolveOutputMode({ verbose: true, quiet: true })).toThrow("mutually exclusive");
	});

	it("validates positive integers, top-ports bounds, port specs, and wordlist paths", () => {
		expect(parsePositiveInt("42")).toBe(42);
		expect(() => parsePositiveInt("0")).toThrow(/positive integer/i);
		expect(() => parsePositiveInt("abc")).toThrow(/positive integer/i);

		expect(parseTopPorts("1000")).toBe(1000);
		expect(() => parseTopPorts("65536")).toThrow("65535");

		expect(parsePortSpec(" 80,443 ")).toBe("80,443");
		expect(() => parsePortSpec("   ")).toThrow("Invalid --ports");
		expect(() => parsePortSpec("-p-")).toThrow("Invalid --ports");

		expect(parseWordlistPath(" ./wordlists/common.txt ")).toBe("./wordlists/common.txt");
		expect(() => parseWordlistPath("   ")).toThrow("Expected non-empty path for --wordlist");

		expect(parseScanTarget(" 192.168.56.114/24 ")).toBe("192.168.56.0/24");
		expect(parseScanTarget(" 192.168.56.114/secret ")).toBe("192.168.56.114/secret");
		expect(() => parseScanTarget("   ")).toThrow("Expected non-empty value for --target");
		expect(() => parseScanTarget("192.168.0.0/23")).toThrow(/too broad/i);
		expect(() => parseScanTarget("192.168.0.0/33")).toThrow(/Invalid IPv4 CIDR/);

		expect(parseVerifyTarget(" http://192.168.56.114 ")).toBe("http://192.168.56.114");
		expect(() => parseVerifyTarget("   ")).toThrow("Expected non-empty value for --target");
		expect(() => parseVerifyTarget("192.168.56.0/24")).toThrow(/only supported by the 'scan'/);
	});

	it("resolves mutually exclusive nmap modes and collects cookies/headers", () => {
		expect(resolveNmapConfig({})).toEqual({ mode: "top-ports", topPorts: 1000 });
		expect(resolveNmapConfig({ topPorts: true })).toEqual({ mode: "top-ports", topPorts: 1000 });
		expect(resolveNmapConfig({ topPorts: 250 })).toEqual({ mode: "top-ports", topPorts: 250 });
		expect(resolveNmapConfig({ fullPorts: true })).toEqual({ mode: "full" });
		expect(resolveNmapConfig({ ports: "80,8080" })).toEqual({ mode: "custom", ports: "80,8080" });
		expect(resolveNmapConfig({ skipNmap: true })).toEqual({ mode: "skip" });
		expect(() => resolveNmapConfig({ fullPorts: true, skipNmap: true })).toThrow("mutually exclusive");

		expect(collectCookies("b=2", ["a=1"])).toEqual(["a=1", "b=2"]);
		expect(collectHeaders("X-Test: val", {})).toEqual({ "X-Test": "val" });
		expect(() => collectHeaders("NoColon", {})).toThrow("Invalid --header");
		expect(() => collectHeaders("   : val", {})).toThrow("Invalid --header key");
	});
});
