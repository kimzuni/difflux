import {
	setProbePolicyBypassDelayForTesting,
} from "@/cli/index.ts";
import {
	setProbeIntervalForTesting,
} from "@/verifier/index.ts";



// Mocked fetches need no real-world pacing; the rate-limit test re-enables `MIN_PROBE_INTERVAL_MS` itself.
setProbeIntervalForTesting(0);
// The `--no-probe-policy` grace period is a human abort window; tests do not wait it out.
setProbePolicyBypassDelayForTesting(0);
