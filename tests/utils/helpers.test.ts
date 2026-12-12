import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	appendHeaderFlags,
	buildOpenAiEndpoint,
	createChalk,
	createDebugLogger,
	getErrorMessage,
	getHeaderCaseInsensitive,
	hasHeaderCaseInsensitive,
	isHttpUrl,
	nonEmpty,
	shellArg,
	shellQuote,
	shouldUseColor,
	slugify,
	toEvidenceSnippet,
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

	it("quotes shell arguments only when needed and escapes embedded single quotes", () => {
		expect(shellQuote("it's")).toBe("'it'\\''s'");
		expect(shellArg("192.168.56.130:3306")).toBe("192.168.56.130:3306");
		expect(shellArg("http://app/?q=1&x=$(id)")).toBe("'http://app/?q=1&x=$(id)'");
		expect(shellArg("")).toBe("''");
	});

	it("normalizes, strips control characters from, and bounds evidence snippets", () => {
		expect(toEvidenceSnippet(undefined)).toBeUndefined();
		expect(toEvidenceSnippet(" \r\n\u0000 ")).toBeUndefined();
		expect(toEvidenceSnippet("a\r\nb\rc\u0007\td")).toBe("a\nb\nc\td");
		expect(toEvidenceSnippet("x".repeat(300))).toHaveLength(250);
		expect(toEvidenceSnippet("abcdef", 3)).toBe("abc");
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

	it("resolves OpenAI-compatible endpoints for root hosts, /v1, Gemini /v1beta/openai, and full paths", () => {
		expect(buildOpenAiEndpoint("http://localhost:11434", "chat/completions"))
			.toBe("http://localhost:11434/v1/chat/completions");
		expect(buildOpenAiEndpoint("https://api.openai.com/v1/", "models"))
			.toBe("https://api.openai.com/v1/models");
		expect(buildOpenAiEndpoint("https://generativelanguage.googleapis.com/v1beta/openai", "chat/completions"))
			.toBe("https://generativelanguage.googleapis.com/v1beta/openai/chat/completions");
		expect(buildOpenAiEndpoint("https://generativelanguage.googleapis.com/v1beta/openai/", "models"))
			.toBe("https://generativelanguage.googleapis.com/v1beta/openai/models");
		expect(buildOpenAiEndpoint("https://generativelanguage.googleapis.com/v1beta/openai/chat/completions", "models"))
			.toBe("https://generativelanguage.googleapis.com/v1beta/openai/models");
		expect(buildOpenAiEndpoint("https://api.openai.com/v1/models", "chat/completions"))
			.toBe("https://api.openai.com/v1/chat/completions");
		expect(buildOpenAiEndpoint("not-a-valid-url", "models"))
			.toBe("not-a-valid-url/v1/models");

		expect(isHttpUrl("http://127.0.0.1:8080/api")).toBe(true);
		expect(isHttpUrl("https://example.com")).toBe(true);
		expect(isHttpUrl("ssh://127.0.0.1:22")).toBe(false);
		expect(isHttpUrl("ftp://127.0.0.1:21")).toBe(false);
		expect(isHttpUrl("not-a-url")).toBe(false);
	});

	it("detects terminal color support from --no-color, NO_COLOR, and TTY state", () => {
		expect(shouldUseColor({ noColor: true, env: {}, isTTY: true })).toBe(false);
		expect(shouldUseColor({ env: { NO_COLOR: "1" }, isTTY: true })).toBe(false);
		expect(shouldUseColor({ env: { NO_COLOR: "" }, isTTY: true })).toBe(true);
		expect(shouldUseColor({ env: {}, isTTY: false })).toBe(false);
		expect(shouldUseColor({ env: {}, isTTY: true })).toBe(true);

		const colored = createChalk(true).green("ok");
		const plain = createChalk(false).green("ok");
		expect(colored).not.toBe("ok");
		expect(Bun.stripANSI(colored)).toBe("ok");
		expect(plain).toBe("ok");
	});

	it("emits stage-prefixed debug messages only when enabled", () => {
		const silentLines: string[] = [];
		const noop = createDebugLogger(false, (line) => silentLines.push(line));
		noop("Recon", "hidden");
		expect(silentLines).toEqual([]);

		const verboseLines: string[] = [];
		const logger = createDebugLogger(true, (line) => verboseLines.push(line), false);
		logger("Recon", "found 2 services");
		logger("Recon", "skipped (cached)");
		expect(verboseLines[0]).toMatch(/\[[0-9: -]+\]\[Recon\] found 2 services$/);
		expect(verboseLines[1]).toMatch(/\[[0-9: -]+\]\[Recon\] skipped \(cached\)$/);

		const coloredLines: string[] = [];
		const colorLogger = createDebugLogger(true, (line) => coloredLines.push(line), true);
		colorLogger("Recon", "skipped (cached)");
		expect(coloredLines[0]).toContain("\x1b[2mskipped (cached)\x1b[22m");
		expect(Bun.stripANSI(coloredLines[0]!)).toMatch(/\[[0-9: -]+\]\[Recon\] skipped \(cached\)$/);
	});
});
