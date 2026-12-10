import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildPlannerMessages,
} from "@/ai/index.ts";
import {
	buildAttackSurfaceGraph,
} from "@/graph/index.ts";



describe("buildPlannerMessages", () => {
	it("builds system and user prompt messages containing the serialized attack surface graph", () => {
		const graph = buildAttackSurfaceGraph({ target: "http://app.local:8080" });
		const messages = buildPlannerMessages(graph, { maxEndpoints: 10, maxHypotheses: 3 });

		expect(messages).toHaveLength(2);
		expect(messages[0]?.role).toBe("system");
		expect(messages[0]?.content).toContain("3 non-destructive");
		expect(messages[1]?.role).toBe("user");
		expect(messages[1]?.content).toContain("http://app.local:8080");
	});
});
