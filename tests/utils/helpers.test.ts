import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	appendHeaderFlags,
	createDebugLogger,
	getErrorMessage,
	getHeaderCaseInsensitive,
	hasHeaderCaseInsensitive,
	nonEmpty,
	slugify,
} from "@/utils/index.ts";



describe("shared utility helpers", () => {
	it("extracts messages from Error instances and non-Error values", () => {
		expect(getErrorMessage(new Error("boom"))).toBe("boom");
		expect(getErrorMessage("raw failure")).toBe("raw failure");
		expect(getErrorMessage(404)).toBe("404");
	});

	it("normalizes nonEmpty strings and returns undefined for blank values", () => {
		expect(nonEmpty("  hello  ")).toBe("hello");
		expect(nonEmpty("   ")).toBeUndefined();
		expect(nonEmpty(undefined)).toBeUndefined();
	});

	it("converts arbitrary text into bounded ASCII hyphenated slugs", () => {
		expect(slugify("SQL Injection (id)!")).toBe("sql-injection-id");
		expect(slugify("---Hello   World---")).toBe("hello-world");
		expect(slugify("a".repeat(60), 10)).toHaveLength(10);
	});

	it("looks up and checks HTTP headers case-insensitively", () => {
		const headers = { "Content-Type": "application/json", "X-Api-Key": "k1" };
		expect(getHeaderCaseInsensitive(headers, "content-type")).toBe("application/json");
		expect(getHeaderCaseInsensitive(headers, "X-API-KEY")).toBe("k1");
		expect(getHeaderCaseInsensitive(headers, "authorization")).toBeUndefined();
		expect(getHeaderCaseInsensitive(undefined, "cookie")).toBeUndefined();

		expect(hasHeaderCaseInsensitive(headers, "CONTENT-TYPE")).toBe(true);
		expect(hasHeaderCaseInsensitive(headers, "cookie")).toBe(false);
	});

	it("appends -H header and Cookie flags to CLI argument arrays", () => {
		const args = ["tool", "-u", "http://app.local"];
		appendHeaderFlags(args, { "Authorization": "Bearer tok", "X-Test": "1" }, ["a=1", "b=2"]);
		expect(args).toEqual([
			"tool",
			"-u",
			"http://app.local",
			"-H",
			"Authorization: Bearer tok",
			"-H",
			"X-Test: 1",
			"-H",
			"Cookie: a=1; b=2",
		]);

		const emptyArgs = ["tool"];
		appendHeaderFlags(emptyArgs, undefined, []);
		expect(emptyArgs).toEqual(["tool"]);
	});

	it("emits stage-prefixed debug messages only when enabled", () => {
		const silentLines: string[] = [];
		const noop = createDebugLogger(false, (line) => silentLines.push(line));
		noop("Recon", "hidden");
		expect(silentLines).toEqual([]);

		const verboseLines: string[] = [];
		const logger = createDebugLogger(true, (line) => verboseLines.push(line));
		logger("Recon", "found 2 services");
		expect(verboseLines).toHaveLength(1);
		expect(Bun.stripANSI(verboseLines[0] ?? "")).toBe("[debug][Recon] found 2 services");
	});
});
