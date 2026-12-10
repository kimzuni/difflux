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

	it("parses verify, doctor, help, and version subcommands", () => {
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

		expect(parseCliArgs([]).command).toBe("help");
		expect(parseCliArgs(["--help"]).command).toBe("help");
		expect(parseCliArgs(["help"]).command).toBe("help");
		expect(parseCliArgs(["scan", "--help"]).command).toBe("help");
		expect(parseCliArgs(["--version"]).command).toBe("version");
		expect(getUsageText()).toContain("difflux");
	});

	it("throws on missing target, unknown flags, invalid numbers, or malformed headers", () => {
		expect(() => parseCliArgs(["scan"])).toThrow("--target");
		expect(() => parseCliArgs(["unknown"])).toThrow(/unknown command/i);
		expect(() => parseCliArgs(["doctor", "--bad-flag"])).toThrow(/unknown option/i);
		expect(() => parseCliArgs(["doctor", "--concurrency", "0"])).toThrow(/positive integer/i);
		expect(() => parseCliArgs(["doctor", "--concurrency", "abc"])).toThrow(/positive integer/i);
		expect(() => parseCliArgs(["scan", "--target", "http://localhost", "--header", "InvalidHeader"])).toThrow("Invalid --header");
		expect(() => parseCliArgs(["scan", "--target", "http://localhost", "--header", "   : value"])).toThrow("Invalid --header key");
	});
});
