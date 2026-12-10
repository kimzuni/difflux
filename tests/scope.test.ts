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
	assertNonDestructivePayload,
	assertRedirectInScope,
	ConcurrencyLimiter,
	DestructivePayloadError,
	isIpInCidr,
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

		const defaultPortScope: TargetScope = {
			...strictScope,
			allowedPorts: [80, 443],
		};
		expect(assertInScope("https://app.local/login", defaultPortScope).protocol).toBe("https:");
	});

	it("blocks external redirects and permits relative or in-scope redirects", () => {
		const relative = assertRedirectInScope("http://app.local:8080/old", "/new?a=1", strictScope);
		expect(relative.toString()).toBe("http://app.local:8080/new?a=1");

		expect(() => assertRedirectInScope("http://app.local:8080/redirect", "https://evil.example.com/steal", strictScope)).toThrow(ScopeViolationError);
	});

	it("blocks IP bypass tricks, embedded credentials, and non-HTTP schemes", () => {
		// Decimal and hex representations of 127.0.0.1 must be blocked when only 10.0.0.0/24 is allowed
		expect(() => assertInScope("http://2130706433:8080/", strictScope)).toThrow(ScopeViolationError);
		expect(() => assertInScope("http://0x7f000001:8080/", strictScope)).toThrow(ScopeViolationError);
		expect(() => assertInScope("http://[::ffff:127.0.0.1]:8080/", strictScope)).toThrow(ScopeViolationError);
		// Userinfo @-confusion bypass
		expect(() => assertInScope("http://app.local@evil.com:8080/", strictScope)).toThrow(ScopeViolationError);
		// Disallowed schemes
		expect(() => assertInScope("file:///etc/passwd", strictScope)).toThrow(ScopeViolationError);

		// In-range CIDR IP and IPv4-mapped IPv6 inside 10.0.0.0/24 are permitted
		expect(assertInScope("http://10.0.0.42:8080/health", strictScope).hostname).toBe("10.0.0.42");
		expect(assertInScope("http://[::ffff:10.0.0.42]:8080/health", strictScope).port).toBe("8080");
	});

	it("evaluates CIDR ranges accurately", () => {
		expect(isIpInCidr("192.168.1.50", "192.168.1.0/24")).toBe(true);
		expect(isIpInCidr("192.168.2.1", "192.168.1.0/24")).toBe(false);
		expect(isIpInCidr("127.0.0.1", "127.0.0.1")).toBe(true);
	});
});

describe("safety guardrails", () => {
	it("blocks destructive SQL and shell payloads while allowing non-destructive probes", () => {
		expect(() => assertNonDestructivePayload("1; DROP TABLE users;--")).toThrow(DestructivePayloadError);
		expect(() => assertNonDestructivePayload("$(rm -rf /tmp/test)")).toThrow(DestructivePayloadError);
		expect(() => assertNonDestructivePayload(":(){ :|:& };:")).toThrow(DestructivePayloadError);

		expect(() => assertNonDestructivePayload("' OR '1'='1")).not.toThrow();
		expect(() => assertNonDestructivePayload("difflux_xss_probe_123")).not.toThrow();
	});

	it("enforces max concurrency ceiling in ConcurrencyLimiter", async () => {
		const limiter = new ConcurrencyLimiter(2);
		let active = 0;
		let peak = 0;

		const tasks = Array.from({ length: 6 }, () => limiter.run(async () => {
			active++;
			peak = Math.max(peak, active);
			await Bun.sleep(10);
			active--;
			return true;
		}));

		const results = await Promise.all(tasks);
		expect(results).toHaveLength(6);
		expect(peak).toBeLessThanOrEqual(2);
	});
});
