import {
	type ChalkInstance,
} from "chalk";

import {
	type AttackSurfaceGraph,
	type EndpointNode,
	type ServiceNode,
	type Severity,
	type VulnerabilityFinding,
} from "@/types/index.ts";
import {
	createChalk,
	shouldUseColor,
} from "@/utils/index.ts";
import {
	isCidrTargetInput,
} from "@/verifier/index.ts";

import {
	type DisplayEndpointGroup,
	formatDiffSummary,
	groupEndpointsForDisplay,
	mapFindingsToEndpoints,
} from "./endpoint-group.ts";



/** ASCII spinner frames rotated during active pipeline stages. */
export const SPINNER_FRAMES = ["-", "\\", "|", "/"] as const;



/** Formatting options controlling ANSI color rendering for terminal output. */
export interface TerminalRenderOptions {
	useColor?: boolean;
	noColor?: boolean;
}

/** Input bundle rendered by `renderTerminalTree`. */
export interface TerminalTreeInput {
	graph: AttackSurfaceGraph;
	findings: VulnerabilityFinding[];
	warnings?: string[];
}

interface TreeNode {
	label: string;
	children?: TreeNode[];
}



function resolveUseColor(options?: TerminalRenderOptions): boolean {
	if (options?.noColor) return false;
	return options?.useColor ?? shouldUseColor();
}

function resolveEndpointPort(parsed: URL): number {
	if (parsed.port) {
		return Number.parseInt(parsed.port, 10);
	}
	return parsed.protocol === "https:" ? 443 : 80;
}

function matchesService(service: ServiceNode, endpoint: EndpointNode): boolean {
	if (!service.isHttp) return false;
	try {
		const parsed = new URL(endpoint.url);
		return parsed.hostname.toLowerCase() === service.host.toLowerCase()
			&& resolveEndpointPort(parsed) === service.port;
	} catch {
		return false;
	}
}

function formatSeverity(c: ChalkInstance, severity: Severity): string {
	const tag = `[${severity.toUpperCase()}]`;
	if (severity === "critical" || severity === "high") return c.red.bold(tag);
	if (severity === "medium") return c.yellow(tag);
	return c.cyan(tag);
}

function formatFindingNode(c: ChalkInstance, finding: VulnerabilityFinding): TreeNode {
	const badge = finding.status === "Confirmed" ? c.red.bold("[CONFIRMED]") : c.yellow("[SUSPECTED]");
	const sev = formatSeverity(c, finding.severity);
	const paramNote = finding.parameter ? ` param=${finding.parameter}` : "";
	const diffNote = formatDiffSummary(finding);
	const meta = c.dim(`(${finding.category}, ${finding.source}${paramNote}${diffNote})`);
	return { label: `${badge} ${sev} ${finding.title} ${meta}` };
}

function formatEndpointGroupNode(c: ChalkInstance, group: DisplayEndpointGroup): TreeNode {
	const sourceText = c.dim(`[${group.sources.join(", ")}]`);
	const paramText = group.params.length > 0 ? ` ${c.dim(`(params: ${group.params.join(", ")})`)}` : "";
	const statusText = group.statusCode !== undefined ? ` ${c.dim(`[${group.statusCode}]`)}` : "";
	return {
		label: `${c.cyan(group.method)} ${group.displayPath} ${sourceText}${paramText}${statusText}`,
		children: group.findings.map((finding) => formatFindingNode(c, finding)),
	};
}

function formatServiceLabel(c: ChalkInstance, service: ServiceNode): string {
	const detail = [service.product, service.version].filter(Boolean).join(" ");
	const detailText = detail ? ` ${c.dim(`(${detail})`)}` : "";
	return `${c.bold(`${service.port}/${service.protocol}`)} ${service.service}${detailText}`;
}

function renderTreeNodes(nodes: TreeNode[], prefix: string, lines: string[]): void {
	for (let i = 0; i < nodes.length; i++) {
		const node = nodes[i]!;
		const isLast = i === nodes.length - 1;
		const connector = isLast ? "└── " : "├── ";
		lines.push(`${prefix}${connector}${node.label}`);
		if (node.children && node.children.length > 0) {
			const childPrefix = `${prefix}${isLast ? "    " : "│   "}`;
			renderTreeNodes(node.children, childPrefix, lines);
		}
	}
}

/** Renders a concise single-line in-progress indicator for a starting pipeline stage. */
export function renderStageStart(
	stage: string,
	options?: TerminalRenderOptions,
	frame: string = SPINNER_FRAMES[0],
): string {
	const c = createChalk(resolveUseColor(options));
	return `${c.cyan(frame)} ${c.bold(stage.padEnd(7))} ${c.dim("running...")}`;
}

/** Formats an elapsed duration in milliseconds into a compact human-readable string (`ms`, `s`, or `m s`). */
export function formatDurationMs(durationMs: number): string {
	const safe = Math.max(0, durationMs);
	if (safe < 1_000) return `${Math.round(safe)}ms`;
	const seconds = safe / 1_000;
	if (seconds < 60) return `${seconds.toFixed(1)}s`;
	const minutes = Math.floor(seconds / 60);
	return `${minutes}m ${(seconds % 60).toFixed(1)}s`;
}

/** Renders a concise single-line completion summary for a pipeline stage with optional elapsed duration. */
export function renderStageSummary(
	stage: string,
	summary: string,
	options?: TerminalRenderOptions,
	durationMs?: number,
): string {
	const c = createChalk(resolveUseColor(options));
	const elapsed = durationMs !== undefined ? ` ${c.dim(`(${formatDurationMs(durationMs)})`)}` : "";
	return `${c.green("✔")} ${c.bold(stage.padEnd(7))} ${c.dim(summary)}${elapsed}`;
}

/**
 * Renders the `AttackSurfaceGraph`, `Confirmed`/`Suspected` findings, and warnings as a Unicode tree.
 * Side-effect free: returns the formatted string for callers to print.
 */
export function renderTerminalTree(
	input: TerminalTreeInput,
	options?: TerminalRenderOptions,
): string {
	const c = createChalk(resolveUseColor(options));
	const { graph } = input;
	const activeFindings = input.findings.filter((f) => f.status !== "FalsePositive");
	const warnings = input.warnings ?? [];
	const { byEndpointId, unmappedFindings } = mapFindingsToEndpoints(graph.endpoints, activeFindings);

	const assignedEndpoints = new Set<string>();
	const rootChildren: TreeNode[] = [];
	const buildServiceNode = (service: ServiceNode): TreeNode => {
		const serviceEndpoints = graph.endpoints.filter((ep) => matchesService(service, ep));
		for (const ep of serviceEndpoints) {
			assignedEndpoints.add(ep.id);
		}
		const grouped = groupEndpointsForDisplay(serviceEndpoints, byEndpointId);
		return {
			label: formatServiceLabel(c, service),
			children: grouped.map((group) => formatEndpointGroupNode(c, group)),
		};
	};

	const servicesByHost = new Map<string, ServiceNode[]>();
	for (const service of graph.services) {
		const list = servicesByHost.get(service.host) ?? [];
		list.push(service);
		servicesByHost.set(service.host, list);
	}
	const groupByHost = servicesByHost.size > 1 || (isCidrTargetInput(graph.target) && servicesByHost.size > 0);

	if (groupByHost) {
		for (const [host, hostServices] of servicesByHost.entries()) {
			rootChildren.push({
				label: c.bold(host),
				children: hostServices.map(buildServiceNode),
			});
		}
	} else {
		for (const service of graph.services) {
			rootChildren.push(buildServiceNode(service));
		}
	}

	const unassignedEndpoints = graph.endpoints.filter((ep) => !assignedEndpoints.has(ep.id));
	for (const group of groupEndpointsForDisplay(unassignedEndpoints, byEndpointId)) {
		rootChildren.push(formatEndpointGroupNode(c, group));
	}

	if (unmappedFindings.length > 0) {
		rootChildren.push({
			label: c.bold("Findings"),
			children: unmappedFindings.map((finding) => formatFindingNode(c, finding)),
		});
	}

	if (warnings.length > 0) {
		rootChildren.push({
			label: c.yellow(`Warnings (${warnings.length})`),
			children: warnings.map((warn) => ({ label: `${c.yellow("⚠")} ${warn}` })),
		});
	}

	if (rootChildren.length === 0) {
		rootChildren.push({ label: c.dim("(no services or endpoints discovered)") });
	}

	const techText = graph.technologies.length > 0
		? ` ${c.dim(`[${graph.technologies.join(", ")}]`)}`
		: "";
	const lines: string[] = [`${c.bold(graph.target)}${techText}`];
	renderTreeNodes(rootChildren, "", lines);
	return lines.join("\n");
}
