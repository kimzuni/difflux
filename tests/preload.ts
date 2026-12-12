import {
	setProbeIntervalForTesting,
} from "@/verifier/index.ts";



// Mocked fetches need no real-world pacing; the rate-limit test re-enables `MIN_PROBE_INTERVAL_MS` itself.
setProbeIntervalForTesting(0);
