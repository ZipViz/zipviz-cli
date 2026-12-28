// Registry-supplied text is escaped before it reaches a terminal, and every
// registry response is read with a size cap.
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { Api } from "../src/api.js";
import { CliError } from "../src/errors.js";
import { makeHarness, type Harness } from "./harness.js";

let h: Harness;
beforeEach(() => { h = makeHarness(); });
afterEach(() => h.cleanup());

const ESC = "\u001b";

describe("human output escapes registry text", () => {
  it("verify escapes control characters in the card's created and url fields", async () => {
    h.registry.addAgent("gary.yc.viz", "ab".repeat(32), {
      url: `https://gary.example/${ESC}]8;;https://evil.example${ESC}\\`,
      created: `${ESC}[2J${ESC}[31mforged‮`,
    });
    const r = await h.cli("verify", "gary.yc.viz");
    expect(r.code).toBe(0);
    expect(r.out + r.err).not.toContain(ESC);
    expect(r.out + r.err).not.toContain("‮");
    expect(r.out).toContain("\\x1b[2J");
  });

  it("JSON output keeps the registry's values as data", async () => {
    h.registry.addAgent("gary.yc.viz", "ab".repeat(32), { created: `${ESC}[2J` });
    const r = await h.cliJson("verify", "gary.yc.viz");
    expect(r.body.created).toBe(`${ESC}[2J`);
  });
});

describe("registry responses are read with a cap", () => {
  it("refuses a response body over the cap and stops reading it", async () => {
    let pulled = 0;
    const chunk = new Uint8Array(64 * 1024).fill(0x20);
    const fetchFn = async () => new Response(new ReadableStream<Uint8Array>({
      pull(controller) { pulled++; if (pulled > 10_000) controller.close(); else controller.enqueue(chunk); },
    }), { status: 200, headers: { "content-type": "application/json" } });
    const api = new Api("https://registry.example.test", fetchFn);
    const error = await api.get("/v1/agent/gary.yc.viz/card").then(() => null, (e: unknown) => e);
    expect(error).toBeInstanceOf(CliError);
    expect((error as CliError).code).toBe("E_RESPONSE_TOO_LARGE");
    expect(pulled).toBeLessThan(100);
  });

  it("still reads an ordinary response", async () => {
    const api = new Api("https://registry.example.test", async () => new Response(JSON.stringify({ ok: true }), { status: 200 }));
    expect(await api.get("/x")).toEqual({ status: 200, body: { ok: true } });
  });
});
