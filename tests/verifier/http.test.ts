import {
	afterAll,
	beforeAll,
	describe,
	expect,
	it,
} from "bun:test";

import {
	type TargetScope,
} from "@/types/index.ts";
import {
	buildCurlCommand,
	computeStructureHash,
	sendScopedRequest,
} from "@/verifier/index.ts";



let server: ReturnType<typeof Bun.serve>;
let baseUrl: string;
let scope: TargetScope;



beforeAll(() => {
	server = Bun.serve({
		hostname: "127.0.0.1",
		port: 0,
		fetch(req) {
			const url = new URL(req.url);
			if (url.pathname === "/static") {
				return new Response(JSON.stringify({ status: "ok" }), {
					status: 200,
					headers: { "Content-Type": "application/json" },
				});
			}
			if (url.pathname === "/redirect-303") {
				return new Response(null, { status: 303, headers: { Location: "/static" } });
			}
			if (url.pathname === "/cookies") {
				const headers = new Headers({ "Content-Type": "application/json" });
				headers.append("Set-Cookie", "a=1; Path=/");
				headers.append("Set-Cookie", "b=2; HttpOnly");
				return new Response(JSON.stringify([{ id: 1 }]), { status: 200, headers });
			}
			return new Response("<html><body><p>ok</p></body></html>", {
				status: 200,
				headers: { "Content-Type": "text/html" },
			});
		},
	});

	baseUrl = `http://127.0.0.1:${server.port}`;
	scope = {
		rawTarget: baseUrl,
		allowedHosts: ["127.0.0.1"],
		allowedCidrs: ["127.0.0.1/32"],
		allowedPorts: [server.port!],
		allowSubdomains: false,
	};
});

afterAll(async () => {
	await server.stop(true);
});



describe("scoped HTTP client, structure hasher, and curl builder", () => {
	it("computes stable structure hashes across JSON objects, arrays, HTML, and invalid JSON", () => {
		expect(computeStructureHash("{\"id\":1,\"name\":\"a\"}", "application/json")).toBe(
			computeStructureHash("{\"id\":999,\"name\":\"zzz\"}", "application/json"),
		);
		expect(computeStructureHash("[{\"id\":1}]", "application/json")).toBe(
			computeStructureHash("[{\"id\":999}]", "application/json"),
		);
		expect(computeStructureHash("{not valid 123", "application/json")).toBe(
			computeStructureHash("{not valid 999", "application/json"),
		);
		expect(computeStructureHash("<div><p>hello</p></div>", "text/html")).toBe(
			computeStructureHash("<div><p>world</p></div>", "text/html"),
		);
		expect(computeStructureHash("plain 123", "text/plain")).toBe(
			computeStructureHash("plain 456", "text/plain"),
		);
	});

	it("generates shell-escaped curl commands for GET and POST requests", () => {
		const cmd = buildCurlCommand({
			method: "POST",
			url: "http://app.local/api?q=a'b",
			headers: { "Content-Type": "application/json" },
			body: "{\"x\":\"1'2\"}",
		});
		expect(cmd).toContain("-X POST");
		expect(cmd).toContain("'Content-Type: application/json'");
		expect(cmd).toContain("'http://app.local/api?q=a'\\''b'");
	});

	it("follows in-scope 303 redirects and preserves multiple Set-Cookie headers", async () => {
		const cookieRes = await sendScopedRequest(
			{ method: "GET", url: `${baseUrl}/cookies`, headers: {} },
			{ scope },
		);
		expect(cookieRes.snapshot.headers["set-cookie"]).toContain("a=1");
		expect(cookieRes.snapshot.headers["set-cookie"]).toContain("b=2");

		const res = await sendScopedRequest(
			{
				method: "POST",
				url: `${baseUrl}/redirect-303`,
				headers: { "Content-Type": "application/x-www-form-urlencoded" },
				body: "key=value",
			},
			{ scope },
		);
		expect(res.snapshot.status).toBe(200);
		expect(res.body).toContain("\"status\":\"ok\"");
		expect(res.request).toEqual({ method: "GET", url: `${baseUrl}/static`, headers: { "Content-Type": "application/x-www-form-urlencoded" }, body: undefined });
	});
});
