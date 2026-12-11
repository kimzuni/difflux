import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	type TargetScope,
} from "@/types/index.ts";
import {
	assertInScope,
	assertRedirectInScope,
	assertValidScanCidr,
	isCidrTargetInput,
	isIpInCidr,
	parseIpv4Cidr,
	ScopeViolationError,
} from "@/verifier/index.ts";



describe("assertInScope", () => {
	const strictScope: TargetScope = {
		rawTarget: "http://app.local:8080",
		allowedHosts: ["app.local"],
		allowedCidrs: ["10.0.0.0/24"],
		allowedPorts: [8080],
		allowSubdomains: false,
	};

	it("permits exact in-scope host and port", () => {
		const url = assertInScope("http://app.local:8080/api/users?id=1", strictScope);
		expect(url.hostname).toBe("app.local");
		expect(url.port).toBe("8080");
	});

	it("enforces subdomain policy and blocks suffix lookalikes", () => {
		expect(() => assertInScope("http://api.app.local:8080/", strictScope)).toThrow(ScopeViolationError);

		const subScope: TargetScope = { ...strictScope, allowSubdomains: true };
		expect(assertInScope("http://api.app.local:8080/", subScope).hostname).toBe("api.app.local");
		expect(() => assertInScope("http://evilapp.local:8080/", subScope)).toThrow(ScopeViolationError);
	});

	it("enforces allowedPorts including implicit HTTP/HTTPS default ports", () => {
		expect(() => assertInScope("http://app.local:9090/", strictScope)).toThrow(ScopeViolationError);
		expect(() => assertInScope("http://app.local/", strictScope)).toThrow(ScopeViolationError);

		const defaultPortScope: TargetScope = { ...strictScope, allowedPorts: [80, 443] };
		expect(assertInScope("https://app.local/login", defaultPortScope).protocol).toBe("https:");
	});

	it("blocks external redirects and permits relative or in-scope redirects", () => {
		const relative = assertRedirectInScope("http://app.local:8080/old", "/new?a=1", strictScope);
		expect(relative.toString()).toBe("http://app.local:8080/new?a=1");

		expect(() => assertRedirectInScope("http://app.local:8080/redirect", "https://evil.example.com/steal", strictScope)).toThrow(ScopeViolationError);
	});

	it("blocks IP bypass tricks, embedded credentials, and non-HTTP schemes", () => {
		expect(() => assertInScope("http://2130706433:8080/", strictScope)).toThrow(ScopeViolationError);
		expect(() => assertInScope("http://0x7f000001:8080/", strictScope)).toThrow(ScopeViolationError);
		expect(() => assertInScope("http://[::ffff:127.0.0.1]:8080/", strictScope)).toThrow(ScopeViolationError);
		expect(() => assertInScope("http://app.local@evil.com:8080/", strictScope)).toThrow(ScopeViolationError);
		expect(() => assertInScope("file:///etc/passwd", strictScope)).toThrow(ScopeViolationError);

		expect(assertInScope("http://10.0.0.42:8080/health", strictScope).hostname).toBe("10.0.0.42");
		expect(assertInScope("http://[::ffff:10.0.0.42]:8080/health", strictScope).port).toBe("8080");
	});

	it("evaluates CIDR ranges accurately and rejects malformed URLs", () => {
		expect(isIpInCidr("192.168.1.50", "192.168.1.0/24")).toBe(true);
		expect(isIpInCidr("192.168.2.1", "192.168.1.0/24")).toBe(false);
		expect(isIpInCidr("127.0.0.1", "127.0.0.1")).toBe(true);
		expect(isIpInCidr("::ffff:10.0.0.42", "10.0.0.0/24")).toBe(true);
		expect(() => assertInScope("not-a-valid-url", strictScope)).toThrow(ScopeViolationError);
		expect(() => assertRedirectInScope("not-a-valid-base", "/next", strictScope)).toThrow(ScopeViolationError);
	});

	it("parses IPv4 CIDR notation and strictly enforces /24 to /32 prefix bounds", () => {
		expect(isCidrTargetInput("192.168.56.0/24")).toBe(true);
		expect(isCidrTargetInput("192.168.56.0/23")).toBe(true);
		expect(isCidrTargetInput("192.168.56.0/-1")).toBe(true);
		expect(isCidrTargetInput("http://192.168.56.0/24")).toBe(false);
		expect(isCidrTargetInput("192.168.56.114/secret")).toBe(false);
		expect(isCidrTargetInput("example.com/24")).toBe(false);

		expect(parseIpv4Cidr("192.168.56.114/24")).toEqual({
			cidr: "192.168.56.0/24",
			ip: "192.168.56.114",
			network: "192.168.56.0",
			prefix: 24,
			hostCount: 256,
		});
		expect(parseIpv4Cidr("10.0.0.1/0")?.network).toBe("0.0.0.0");
		expect(parseIpv4Cidr("192.168.56.0/33")).toBeNull();
		expect(parseIpv4Cidr("invalid")).toBeNull();

		expect(assertValidScanCidr("192.168.56.0/24").hostCount).toBe(256);
		expect(assertValidScanCidr("192.168.56.114/32").cidr).toBe("192.168.56.114/32");
		expect(() => assertValidScanCidr("192.168.56.0/23")).toThrow(/too broad/i);
		expect(() => assertValidScanCidr("10.0.0.0/8")).toThrow(/too broad/i);
		expect(() => assertValidScanCidr("192.168.56.0/33")).toThrow(/Invalid IPv4 CIDR/);
		expect(() => assertValidScanCidr("192.168.56.0/-1")).toThrow(/Invalid IPv4 CIDR/);
	});
});
