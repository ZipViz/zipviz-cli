#!/usr/bin/env node
import { writeProblem } from "./errors.js";
import { defaultDeps, run } from "./main.js";

// The reader may close early, as in `zipviz backup | head -3`. The command still finishes: `redeem`
// may be about to save the key it just registered.
let outputLost = false;
for (const stream of [process.stdout, process.stderr]) {
  // A full disk under `zipviz backup > file` must not stop it either, but it is a failure.
  stream.on("error", (e: NodeJS.ErrnoException) => {
    if (e.code === "EPIPE") return;
    if (!outputLost && stream === process.stdout) process.stderr.write(`zipviz: cannot write the output: ${writeProblem(e)}\n`);
    outputLost = true;
    process.exitCode ||= 1;
  });
}

const code = await run(process.argv.slice(2), defaultDeps());
process.exitCode = code || (outputLost ? 1 : 0);
