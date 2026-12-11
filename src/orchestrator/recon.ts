import {
	runFfufScan,
	runKatanaScan,
	runNmapScan,
} from "@/scanners/index.ts";
import {
	type EndpointNode,
	type ScanConfig,
	type ServiceNode,
	type TargetScope,
} from "@/types/index.ts";
import {
	createDebugLogger,
	type DebugLogger,
	shouldUseColor,
	type SubprocessRunner,
} from "@/utils/index.ts";
import {
	assertInScope,
	assertRedirectInScope,
} from "@/verifier/index.ts";



const DEFAULT_MAX_KATANA_SEEDS = 50;



/** Injectable dependencies for deterministic testing of `runReconStage`. */
export interface ReconDependencies {
	runCmd?: SubprocessRunner;
	whichFn?: (binary: string) => string | null;
	fileExistsFn?: (path: string) => Promise<boolean>;
	wordlistFetchFn?: (url: string, init?: RequestInit) => Promise<Response>;
	debugLog?: DebugLogger;
}

/** Combined service and endpoint outputs returned by the `Recon` pipeline stage. */
export interface ReconStageResult {
	services: ServiceNode[];
	endpoints: EndpointNode[];
	warnings: string[];
}



function runReconNmap(targetHost: string, config: ScanConfig, scannerTimeoutMs: number, deps: ReconDependencies) {
	const nmap = config.nmap;
	if (nmap?.mode === "skip") {
		return Promise.resolve({ services: [], warnings: [] });
	}
	if (nmap?.mode === "full") {
		return runNmapScan(targetHost, { timeoutMs: scannerTimeoutMs, ports: "-", runCmd: deps.runCmd });
	}
	if (nmap?.mode === "custom") {
		return runNmapScan(targetHost, { timeoutMs: scannerTimeoutMs, ports: nmap.ports, runCmd: deps.runCmd });
	}
	return runNmapScan(targetHost, {
		timeoutMs: scannerTimeoutMs,
		topPorts: nmap?.topPorts ?? 1_000,
		runCmd: deps.runCmd,
	});
}

/** Derives deduplicated in-scope HTTP/HTTPS base URLs from `targetUrl` and `nmap`-discovered services. */
export function discoverHttpBaseUrls(targetUrl: URL, services: ServiceNode[], scope: TargetScope): string[] {
	const urls = new Set<string>([targetUrl.toString()]);

	for (const svc of services) {
		if (!svc.isHttp) continue;
		const scheme = svc.scheme ?? "http";
		const isDefaultPort = (scheme === "http" && svc.port === 80) || (scheme === "https" && svc.port === 443);
		const candidate = isDefaultPort ? `${scheme}://${svc.host}/` : `${scheme}://${svc.host}:${svc.port}/`;
		try {
			urls.add(assertInScope(candidate, scope).toString());
		} catch {
			// Skip services whose resolved host or port falls outside the authorized TargetScope.
		}
	}

	return [...urls];
}

/** Combines base HTTP URLs with `ffuf`-discovered paths and in-scope redirects into bounded `katana` seeds. */
export function buildKatanaSeeds(
	httpBaseUrls: string[],
	ffufEndpoints: EndpointNode[],
	scope: TargetScope,
	maxSeeds = DEFAULT_MAX_KATANA_SEEDS,
): string[] {
	const seeds: string[] = [];
	const seen = new Set<string>();

	const tryAdd = (rawUrl: string): void => {
		if (seeds.length >= maxSeeds) return;
		try {
			const normalized = assertInScope(rawUrl, scope).toString();
			if (!seen.has(normalized)) {
				seen.add(normalized);
				seeds.push(normalized);
			}
		} catch {
			// Ignore out-of-scope URLs.
		}
	};

	for (const base of httpBaseUrls) {
		tryAdd(base);
	}

	for (const ep of ffufEndpoints) {
		tryAdd(ep.url);
		const location = ep.headers.location;
		if (location) {
			try {
				const resolvedRedirect = assertRedirectInScope(ep.url, location, scope).toString();
				tryAdd(resolvedRedirect);
			} catch {
				// Ignore out-of-scope redirects.
			}
		}
	}

	return seeds;
}

/**
 * Executes the chained `nmap -> ffuf -> katana` recon stage for `targetUrl`.
 * Skips `ffuf` gracefully when `--no-fuzz` is set or `ffuf` is unavailable, while still propagating explicit `--wordlist` errors.
 */
export async function runReconStage(
	targetUrl: URL,
	config: ScanConfig,
	scannerTimeoutMs: number,
	deps: ReconDependencies = {},
): Promise<ReconStageResult> {
	const log = deps.debugLog ?? createDebugLogger(
		config.outputMode === "verbose",
		console.error,
		shouldUseColor({ noColor: config.noColor }),
	);
	const warnings: string[] = [];

	log("Recon", `Running nmap (mode=${config.nmap?.mode ?? "top-ports"}) against ${targetUrl.hostname} (scannerTimeout=${scannerTimeoutMs}ms)`);
	const nmapRes = await runReconNmap(targetUrl.hostname, config, scannerTimeoutMs, deps);
	warnings.push(...nmapRes.warnings);

	const httpBaseUrls = discoverHttpBaseUrls(targetUrl, nmapRes.services, config.scope);
	const ffufEndpoints: EndpointNode[] = [];

	if (config.noFuzz) {
		log("Recon", "Skipping ffuf hidden path discovery (--no-fuzz)");
	} else {
		for (const baseUrl of httpBaseUrls) {
			log("Recon", `Running ffuf against ${baseUrl}`);
			const ffufRes = await runFfufScan(baseUrl, {
				wordlistPath: config.wordlistPath,
				timeoutMs: scannerTimeoutMs,
				headers: config.headers,
				cookies: config.cookies,
				whichFn: deps.whichFn,
				fileExistsFn: deps.fileExistsFn,
				fetchFn: deps.wordlistFetchFn,
				runCmd: deps.runCmd,
			});
			warnings.push(...ffufRes.warnings);
			ffufEndpoints.push(...ffufRes.endpoints);
			log("Recon", `ffuf completed for ${baseUrl}: paths=${ffufRes.endpoints.length}, skipped=${ffufRes.skipped}`);
		}
	}

	const katanaSeeds = buildKatanaSeeds(httpBaseUrls, ffufEndpoints, config.scope);
	log("Recon", `Running katana with ${katanaSeeds.length} seed(s) (scannerTimeout=${scannerTimeoutMs}ms)`);
	const katanaRes = await runKatanaScan(katanaSeeds, {
		timeoutMs: scannerTimeoutMs,
		headers: config.headers,
		cookies: config.cookies,
		runCmd: deps.runCmd,
	});
	warnings.push(...katanaRes.warnings);

	const endpoints = [...ffufEndpoints, ...katanaRes.endpoints];
	log("Recon", `Completed: services=${nmapRes.services.length}, ffuf=${ffufEndpoints.length}, katana=${katanaRes.endpoints.length}`);
	return {
		services: nmapRes.services,
		endpoints,
		warnings,
	};
}
