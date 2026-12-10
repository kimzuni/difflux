import {
	runCli,
} from "@/cli/index.ts";



if (import.meta.main) {
	const exitCode = await runCli(process.argv.slice(2));
	process.exit(exitCode);
}
