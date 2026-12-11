import {
	rm,
} from "node:fs/promises";
import {
	tmpdir,
} from "node:os";
import {
	join,
} from "node:path";

import {
	afterAll,
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildAttackSurfaceGraph,
	loadAttackSurfaceGraph,
	parseAttackSurfaceGraphJson,
	writeAttackSurfaceGraph,
} from "@/graph/index.ts";



const TEMP_DIR = join(tmpdir(), `difflux-graph-io-test-${Date.now()}`);



afterAll(async () => {
	await rm(TEMP_DIR, { recursive: true, force: true });
});



describe("graph.json serialization and Zod loader", () => {
	it("writes and reloads a valid AttackSurfaceGraph from disk", async () => {
		const graph = buildAttackSurfaceGraph({
			target: "http://192.168.56.114/",
			services: [
				{ host: "192.168.56.114", port: 80, protocol: "tcp", service: "http", isHttp: true, scheme: "http", technologies: ["apache"] },
			],
			endpoints: [
				{
					id: "GET:http://192.168.56.114/search",
					url: "http://192.168.56.114/search?q=1",
					method: "GET",
					path: "/search",
					queryParams: ["q"],
					formFields: [],
					headers: {},
					statusCode: 200,
					authRequired: false,
					attackSurfaceScore: 4,
					tags: [],
					source: "katana",
				},
			],
		});

		const graphPath = await writeAttackSurfaceGraph(graph, TEMP_DIR);
		expect(graphPath).toBe(join(TEMP_DIR, "graph.json"));
		const reloaded = await loadAttackSurfaceGraph(graphPath);
		expect(reloaded).toEqual(graph);
	});

	it("throws descriptive errors for missing files, malformed JSON, and invalid graph schemas", async () => {
		let missingErr: unknown;
		try {
			await loadAttackSurfaceGraph(join(TEMP_DIR, "does-not-exist.json"));
		} catch (error) {
			missingErr = error;
		}
		expect(missingErr).toBeInstanceOf(Error);
		expect((missingErr as Error).message).toContain("Graph file not found");

		expect(() => parseAttackSurfaceGraphJson("{not valid json")).toThrow("Invalid graph JSON");
		expect(() => parseAttackSurfaceGraphJson(JSON.stringify({ target: "" }))).toThrow("Invalid AttackSurfaceGraph schema (target)");
		expect(() => parseAttackSurfaceGraphJson(JSON.stringify("not-an-object"))).toThrow("Invalid AttackSurfaceGraph schema");
	});
});
