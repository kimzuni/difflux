import {
	describe,
	expect,
	it,
} from "bun:test";
import {
	z,
} from "zod";

import {
	parseJsonlWithSchema,
	parseJsonUnknown,
	parseLLMPlanResponse,
	stripMarkdownCodeFence,
} from "@/utils/index.ts";



describe("JSON sanitizers and parsers", () => {
	it("strips markdown JSON code fences and parses raw JSON safely", () => {
		const fenced = "```json\n{\"hypotheses\": []}\n```";
		expect(stripMarkdownCodeFence(fenced)).toBe("{\"hypotheses\": []}");
		expect(parseJsonUnknown(fenced)).toEqual({ ok: true, value: { hypotheses: [] } });
		expect(parseJsonUnknown("{bad json").ok).toBe(false);
	});

	it("parses valid fenced LLM plan JSON and rejects invalid payloads", () => {
		const raw = [
			"```json",
			JSON.stringify({
				hypotheses: [
					{
						title: "Reflected Parameter Probe",
						category: "xss",
						severity: "medium",
						targetEndpoint: "http://localhost:8080/search",
						parameter: "q",
						rationale: "Query parameter may be reflected unescaped.",
						steps: [
							{
								name: "send-marker",
								method: "GET",
								url: "http://localhost:8080/search?q=difflux_probe_123",
							},
						],
						expectedIndicators: ["difflux_probe_123"],
					},
				],
			}),
			"```",
		].join("\n");

		const result = parseLLMPlanResponse(raw);
		expect(result.ok).toBe(true);
		if (result.ok) {
			expect(result.value.hypotheses).toHaveLength(1);
			expect(result.value.hypotheses[0]?.title).toBe("Reflected Parameter Probe");
		}

		const omittedIndicators = parseLLMPlanResponse({
			hypotheses: [
				{
					title: "Missing Indicators Field",
					category: "misconfig",
					severity: "low",
					targetEndpoint: "http://localhost:8080/",
					rationale: "LLM omitted expectedIndicators.",
					steps: [
						{ name: "probe", method: "POST", url: "http://localhost:8080/login", body: { user: "admin" } },
						{ name: "followup", method: "GET", url: "http://localhost:8080/", body: null },
					],
				},
			],
		});
		expect(omittedIndicators.ok).toBe(true);
		if (omittedIndicators.ok) {
			expect(omittedIndicators.value.hypotheses[0]?.expectedIndicators).toEqual([]);
			expect(omittedIndicators.value.hypotheses[0]?.steps[0]?.body).toBe("{\"user\":\"admin\"}");
			expect(omittedIndicators.value.hypotheses[0]?.steps[1]?.body).toBeUndefined();
		}

		expect(parseLLMPlanResponse("{bad json").ok).toBe(false);
		expect(parseLLMPlanResponse({ hypotheses: [{ title: "" }] }).ok).toBe(false);
		expect(parseLLMPlanResponse({ wrongKey: [] }).ok).toBe(false);
	});

	it("parses valid JSONL lines against a Zod schema while skipping blank, malformed, and invalid lines", () => {
		const ItemSchema = z.object({ id: z.number(), name: z.string() });
		const jsonl = [
			"",
			JSON.stringify({ id: 1, name: "ok" }),
			"{malformed json",
			JSON.stringify({ id: "wrong-type", name: "skip" }),
			JSON.stringify({ id: 2, name: "second" }),
		].join("\n");

		expect(parseJsonlWithSchema(jsonl, ItemSchema)).toEqual([
			{ id: 1, name: "ok" },
			{ id: 2, name: "second" },
		]);
	});
});
