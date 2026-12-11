import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	isStaticAssetUrl,
	parseKatanaJsonl,
	runKatanaScan,
} from "@/scanners/index.ts";



const SAMPLE_KATANA_JSONL = [
	JSON.stringify({
		request: { method: "GET", endpoint: "http://app.local:8080/assets/main.css" },
		response: { status_code: 200 },
	}),
	JSON.stringify({
		request: { method: "GET", endpoint: "http://app.local:8080/api/items?id=42&sort=asc" },
		response: {
			status_code: 200,
			headers: { "Content-Type": "application/json" },
			technologies: ["Express"],
		},
	}),
	JSON.stringify({
		request: {
			method: "POST",
			endpoint: "http://app.local:8080/login",
			body: "username=alice&password=secret",
		},
		response: {
			status_code: 401,
			headers: { "content-type": "text/html" },
			body: "<form><input name=\"csrf_token\" value=\"abc\"/></form>",
		},
	}),
	"{invalid json line",
].join("\n");

describe("katana JSONL parser and runner", () => {
	it("identifies static assets and malformed JS fragment URLs accurately", () => {
		expect(isStaticAssetUrl("http://app.local/static/logo.PNG")).toBe(true);
		expect(isStaticAssetUrl("http://app.local/fonts/inter.woff2?v=1")).toBe(true);
		expect(isStaticAssetUrl("http://app.local/secret/wp-includes/js/%27%20+%20foo%20+%20%27")).toBe(true);
		expect(isStaticAssetUrl("http://app.local/secret/wp-includes/js/%3C")).toBe(true);
		expect(isStaticAssetUrl("http://app.local/api/users.json")).toBe(false);
		expect(isStaticAssetUrl("http://app.local/login")).toBe(false);
		expect(isStaticAssetUrl("not-a-valid-url")).toBe(false);
	});

	it("parses JSONL endpoints, skips static assets and invalid lines, and extracts params/forms", () => {
		const endpoints = parseKatanaJsonl(SAMPLE_KATANA_JSONL);
		expect(endpoints).toHaveLength(2);

		const api = endpoints.find((e) => e.path === "/api/items");
		expect(api?.method).toBe("GET");
		expect(api?.queryParams).toEqual(["id", "sort"]);
		expect(api?.contentType).toBe("application/json");
		expect(api?.tags).toEqual(["express"]);
		expect(api?.authRequired).toBe(false);

		const login = endpoints.find((e) => e.path === "/login");
		expect(login?.method).toBe("POST");
		expect(login?.formFields).toEqual(["username", "password", "csrf_token"]);
		expect(login?.authRequired).toBe(true);
	});

	it("invokes katana with safe argument vector and forwards headers/cookies", async () => {
		let capturedCmd: string[] = [];
		const result = await runKatanaScan("http://app.local:8080", {
			depth: 3,
			headers: { "X-Api-Key": "secret" },
			cookies: ["sid=1", "role=user"],
			runCmd: (cmd) => {
				capturedCmd = cmd;
				return Promise.resolve({
					exitCode: 0,
					stdout: SAMPLE_KATANA_JSONL,
					stderr: "",
					timedOut: false,
				});
			},
		});

		expect(capturedCmd).toEqual([
			"katana",
			"-jsonl",
			"-silent",
			"-u",
			"http://app.local:8080",
			"-d",
			"3",
			"-H",
			"X-Api-Key: secret",
			"-H",
			"Cookie: sid=1; role=user",
		]);
		expect(result.warnings).toEqual([]);
		expect(result.endpoints).toHaveLength(2);

		let multiCmd: string[] = [];
		await runKatanaScan(["http://app.local:8080/", "http://app.local:8080/hidden", "http://app.local:8080/"], {
			runCmd: (cmd) => {
				multiCmd = cmd;
				return Promise.resolve({ exitCode: 0, stdout: "", stderr: "", timedOut: false });
			},
		});
		expect(multiCmd).toEqual([
			"katana",
			"-jsonl",
			"-silent",
			"-u",
			"http://app.local:8080/",
			"-u",
			"http://app.local:8080/hidden",
		]);

		expect(await runKatanaScan(["   "])).toEqual({ endpoints: [], warnings: [] });
	});

	it("returns warnings instead of throwing when katana fails", async () => {
		const result = await runKatanaScan("http://app.local:8080", {
			runCmd: () => Promise.resolve({ exitCode: 1, stdout: "", stderr: "katana not found", timedOut: false }),
		});

		expect(result.endpoints).toEqual([]);
		expect(result.warnings[0]).toContain("katana exited with code 1");

		const jsonBodyLine = [
			JSON.stringify({
				request: { method: "POST", endpoint: "http://app.local:8080/api/json", body: "{\"user\":\"a\",\"role\":\"b\"}" },
				response: { status_code: 200 },
			}),
			JSON.stringify({
				request: { method: "POST", endpoint: "http://app.local:8080/api/bad-json", body: "{not-valid-json" },
				response: { status_code: 200 },
			}),
			JSON.stringify({
				request: { method: "GET", endpoint: "not-a-valid-url" },
				response: { status_code: 200 },
			}),
		].join("\n");
		const parsedJson = parseKatanaJsonl(jsonBodyLine);
		expect(parsedJson).toHaveLength(2);
		expect(parsedJson[0]?.formFields).toEqual(["user", "role"]);
		expect(parsedJson[1]?.formFields).toEqual([]);

		const crashed = await runKatanaScan("http://app.local:8080", {
			runCmd: () => Promise.reject(new Error("spawn ENOENT")),
		});
		expect(crashed.warnings[0]).toContain("spawn ENOENT");
	});
});
