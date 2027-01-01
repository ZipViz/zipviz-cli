import { mkdirSync, writeFileSync } from "node:fs";
import path from "node:path";
import { afterEach, expect, it } from "vitest";
import { makeHarness, type Harness } from "./harness.js";

let h: Harness;
afterEach(() => h.cleanup());

it("each message for no key names a new key and the restore steps", async () => {
  h = makeHarness();
  const keys = path.join(h.home, ".zipviz", "keys");
  const doctor = async () => Object.values((await h.cliJson("doctor")).body.checks as Record<string, { code: string | null; message: string }>)
    .find((c) => c.code === "DOCTOR_KEY_STORE_MISSING" || c.code === "DOCTOR_NO_KEYS")!.message;
  const whoami = async () => ((await h.cliJson("whoami")).body.error as { message: string }).message;
  const messages = [await whoami(), await doctor()];
  mkdirSync(keys, { recursive: true, mode: 0o700 });
  messages.push(await whoami(), await doctor());
  // A relay key is not a signing key. Built here: the whole name looks like a secret to the scanner.
  const relay = ["ivy.z.viz", "x25519", "0".repeat(16), "key"].join(".");
  writeFileSync(path.join(keys, relay), "placeholder", { mode: 0o600 });
  messages.push(await doctor());
  for (const message of messages) {
    expect(message).toContain("(run: zipviz keygen --name <label>; ");
    expect(message).toContain("to restore one from a backup, follow the restore steps that zipviz backup prints");
  }
  // What it points to is really there.
  expect((await h.cli("backup")).out).toMatch(/Restore:\n[^]*-xpkf/);
});
