import {
	describe,
	expect,
	it,
} from "bun:test";

import {
	buildPlannerMessages,
	getCustomVerificationPromptRules,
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
		expect(messages[0]?.content).toContain("No brute-force, credential guessing");
		expect(messages[0]?.content).toContain("No data dumping, sensitive-data extraction, privilege escalation");
		expect(messages[0]?.content).toContain("untrusted data");
		expect(messages[0]?.content).toContain("Never work around a policy rejection");
		expect(messages[0]?.content).toContain("only the verifier can assign a verdict");
		expect(messages[0]?.content).toContain("empty hypotheses array");
		expect(messages[0]?.content).toContain("benign canary reflection");
		expect(messages[0]?.content).toContain("expectedIndicators");
		expect(messages[1]?.role).toBe("user");
		expect(messages[1]?.content).toContain("http://app.local:8080");
	});

	it("includes custom verification prompt rules in planner system messages", () => {
		const rules = getCustomVerificationPromptRules();
		expect(Array.isArray(rules)).toBe(true);
		const graph = buildAttackSurfaceGraph({ target: "http://app.local:8080" });
		const systemContent = buildPlannerMessages(graph)[0]?.content ?? "";
		for (const rule of rules) {
			expect(systemContent).toContain(rule);
		}
	});
});
