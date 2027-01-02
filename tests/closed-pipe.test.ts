import { execFileSync, spawn } from "node:child_process";
import { mkdirSync, mkdtempSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import path from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { FakeRegistry } from "./harness.js";

const root = path.resolve(import.meta.dirname, "..");
let dir: string;
let server: Server;
const registry = new FakeRegistry();

beforeAll(async () => {
  // Built inside node_modules, so it finds the dependencies and never uses an old dist/.
  dir = mkdtempSync(path.join(root, "node_modules", ".closed-pipe-"));
  mkdirSync(path.join(dir, "home"));
  writeFileSync(path.join(dir, "package.json"), '{"type":"module"}');
  execFileSync(process.execPath, [path.join(root, "node_modules/typescript/bin/tsc"), "-p", "tsconfig.build.json", "--outDir", path.join(dir, "dist")], { cwd: root });
  server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c: Buffer) => chunks.push(c)).on("end", () => {
      const body = Buffer.concat(chunks).toString("utf8");
      void registry.fetch(`http://${req.headers.host}${req.url}`, { method: req.method, ...(body ? { body } : {}) }).then(async (answer) => {
        res.writeHead(answer.status, { "content-type": "application/json" }).end(await answer.text());
      });
    });
  });
  await new Promise<void>((resolve) => { server.listen(0, "127.0.0.1", resolve); });
}, 60_000);
afterAll(() => {
  server?.close();
  if (dir) rmSync(dir, { recursive: true, force: true });
});

/** Runs the real command with the reader of `closed` already gone, as after `| head` has what it wants. */
function runClosed(closed: "stdout" | "stderr", ...argv: string[]): Promise<{ code: number | null; signal: string | null; other: string }> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, [path.join(dir, "dist/cli.js"), ...argv], {
      env: { PATH: process.env.PATH, HOME: path.join(dir, "home"), USERPROFILE: path.join(dir, "home") }, stdio: ["ignore", "pipe", "pipe"],
    });
    let other = "";
    child[closed].destroy();
    child[closed === "stdout" ? "stderr" : "stdout"].on("data", (d: Buffer) => { other += d.toString("utf8"); });
    child.on("error", reject).on("close", (code, signal) => resolve({ code, signal, other }));
  });
}

describe("output closed by its reader", () => {
  it.each([["--help"], ["backup"]])("%s ends quietly", async (command) => {
    expect(await runClosed("stdout", command)).toEqual({ code: 0, signal: null, other: "" });
  }, 30_000);

  it("a failing command keeps its own exit code", async () => {
    expect(await runClosed("stderr", "no-such-command")).toEqual({ code: 2, signal: null, other: "" });
  }, 30_000);

  it("redeem still finishes the registration and saves the key under its name", async () => {
    const { port } = server.address() as AddressInfo;
    const code = registry.mintCode("stu.smc.viz");
    await runClosed("stdout", "keygen");
    expect(await runClosed("stdout", "redeem", code, "--name", "leaf", "--api", `http://127.0.0.1:${port}`)).toEqual({ code: 0, signal: null, other: "" });
    expect(registry.agents.has("leaf-1000.z.viz")).toBe(true);
    expect(readdirSync(path.join(dir, "home/.zipviz/keys"))).toEqual(["leaf-1000.z.viz.key"]);
  }, 30_000);
});
