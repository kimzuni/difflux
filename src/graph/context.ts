import {
	type AttackSurfaceGraph,
	type TargetScope,
} from "@/types/index.ts";
import {
	isHttpUrl,
} from "@/utils/index.ts";
import {
	type FetchLike,
	sendScopedRequest,
} from "@/verifier/index.ts";



const DEFAULT_MAX_CONTEXT_ENDPOINTS = 8;
const MAX_SNIPPET_CHARS = 240;

const HTML_TECH_SIGNATURES: readonly [RegExp, string][] = [
	[/\/wp-(?:content|includes)\//i, "wordpress"],
	[/drupal\.settings|\/sites\/default\/files\//i, "drupal"],
	[/\/media\/system\/js\/|joomla/i, "joomla"],
	[/phpmyadmin/i, "phpmyadmin"],
	[/laravel_session|csrf-token/i, "laravel"],
];



/** Structured page metadata extracted from an HTTP response for LLM reasoning and tech detection. */
export interface ExtractedPageContext {
	pageTitle?: string;
	generator?: string;
	bodySnippet?: string;
	formFields: string[];
	technologies: string[];
}

/** Options controlling non-destructive HTML context enrichment in `enrichGraphPageContext`. */
export interface GraphContextEnrichOptions {
	scope: TargetScope;
	timeoutMs: number;
	headers?: Record<string, string>;
	maxEndpoints?: number;
	fetchFn?: FetchLike;
}



function collapseSpace(text: string): string {
	return text.replace(/\s+/g, " ").trim();
}

function extractMetaGenerator(html: string): string | undefined {
	const m1 = /<meta[^>]+name=["']generator["'][^>]+content=["']([^"']+)["']/i.exec(html);
	const m2 = /<meta[^>]+content=["']([^"']+)["'][^>]+name=["']generator["']/i.exec(html);
	const value = collapseSpace(m1?.[1] ?? m2?.[1] ?? "");
	return value ? value.slice(0, 120) : undefined;
}

function extractFormInputNames(html: string): string[] {
	const names = new Set<string>();
	const pattern = /<(?:input|select|textarea)\b[^>]*\bname=["']([^"']+)["']/gi;
	let match = pattern.exec(html);
	while (match !== null) {
		const name = match[1]?.trim();
		if (name && name.length <= 64) names.add(name);
		match = pattern.exec(html);
	}
	return [...names];
}

function extractTechnologiesFromPage(html: string, headers: Record<string, string>, generator?: string): string[] {
	const techs = new Set<string>();
	const poweredBy = headers["x-powered-by"]?.trim().toLowerCase();
	if (poweredBy) {
		const token = poweredBy.split(/[/\s;]/)[0]?.trim();
		if (token) techs.add(token);
	}
	if (generator) {
		const token = generator.toLowerCase().split(/[/\s]/)[0]?.trim();
		if (token) techs.add(token);
	}
	for (const [pattern, tech] of HTML_TECH_SIGNATURES) {
		if (pattern.test(html)) techs.add(tech);
	}
	return [...techs];
}

/** Extracts title, CMS generator, form fields, body snippet, and tech clues from an HTML response. */
export function parseHtmlPageContext(html: string, headers: Record<string, string> = {}): ExtractedPageContext {
	const titleMatch = /<title[^>]*>([\s\S]*?)<\/title>/i.exec(html);
	const rawTitle = titleMatch?.[1] ? collapseSpace(titleMatch[1]) : "";
	const pageTitle = rawTitle ? rawTitle.slice(0, 120) : undefined;
	const generator = extractMetaGenerator(html);
	const formFields = extractFormInputNames(html);
	const technologies = extractTechnologiesFromPage(html, headers, generator);
	const stripped = collapseSpace(
		html
			.replace(/<script\b[\s\S]*?<\/script>/gi, " ")
			.replace(/<style\b[\s\S]*?<\/style>/gi, " ")
			.replace(/<[^>]+>/g, " "),
	);
	const bodySnippet = stripped ? stripped.slice(0, MAX_SNIPPET_CHARS) : undefined;
	return { pageTitle, generator, bodySnippet, formFields, technologies };
}

/**
 * Fetches top HTTP(S) endpoints within `scope` to enrich `AttackSurfaceGraph` with HTML titles,
 * CMS generators, form inputs, body snippets, and newly detected technologies.
 */
export async function enrichGraphPageContext(
	graph: AttackSurfaceGraph,
	options: GraphContextEnrichOptions,
): Promise<AttackSurfaceGraph> {
	const maxEndpoints = options.maxEndpoints ?? DEFAULT_MAX_CONTEXT_ENDPOINTS;
	const discoveredTechs = new Set(graph.technologies);
	const candidates = graph.endpoints.filter((ep) => isHttpUrl(ep.url)).slice(0, maxEndpoints);

	for (const ep of candidates) {
		try {
			const res = await sendScopedRequest(
				{ method: "GET", url: ep.url, headers: { ...ep.headers, ...options.headers } },
				{ scope: options.scope, timeoutMs: options.timeoutMs, fetchFn: options.fetchFn },
			);
			const contentType = res.snapshot.headers["content-type"] ?? ep.contentType;
			ep.statusCode ??= res.snapshot.status;
			if (contentType) ep.contentType = contentType;
			if (!res.body) continue;

			const ctx = parseHtmlPageContext(res.body, res.snapshot.headers);
			if (ctx.pageTitle) ep.pageTitle = ctx.pageTitle;
			if (ctx.generator) ep.generator = ctx.generator;
			if (ctx.bodySnippet) ep.bodySnippet = ctx.bodySnippet;
			if (ctx.formFields.length > 0) {
				ep.formFields = [...new Set([...ep.formFields, ...ctx.formFields])];
			}
			for (const tech of ctx.technologies) discoveredTechs.add(tech);
		} catch {
			// Skip unreachable or out-of-scope endpoints without aborting graph construction.
		}
	}

	graph.technologies = [...discoveredTechs].sort();
	return graph;
}
