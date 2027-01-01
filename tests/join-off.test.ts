// The route is off unless ZIPVIZ_LOCAL_SIGNER_ROUTE=1. Off, the
// command line is exactly what it was: no join command, the same help, and
// keygen and redeem with no notice. On, key files are test-only.
import { rename } from "node:fs/promises";
import { afterEach, describe, expect, it } from "vitest";
import { USAGE } from "../src/main.js";
import { makeHarness, type Harness } from "./harness.js";
import { JOIN_ARGS, makeSignupHarness, type SignupHarness } from "./signup-helpers.js";

let h: Harness | null = null;
let s: SignupHarness | null = null;
afterEach(() => { h?.cleanup(); s?.cleanup(); h = null; s = null; });

describe("switched off (the default)", () => {
  it("has no join command and the help is unchanged", async () => {
    h = makeHarness();
    const r = await h.cliJson("join", "--name", "fixture");
    expect(r.code).toBe(2);
    expect(r.body).toMatchObject({ ok: false, error: { code: "E_USAGE", message: "unknown command: join" } });
    const help = await h.cli("--help");
    expect(help.out).toBe(`${USAGE}\n`);
    expect(USAGE).not.toContain("zipviz join");
    expect(USAGE).not.toMatch(/test only|test-only/i);
  });

  it("keygen prints no notice", async () => {
    h = makeHarness();
    const r = await h.cli("keygen");
    expect(r.code).toBe(0);
    expect(r.err).toBe("");
    const j = await h.cliJson("keygen", "--name", "other");
    expect(j.body).not.toHaveProperty("notice");
  });
});

describe("switched on: key files are for testing only", () => {
  it("keygen prints the test-only notice", async () => {
    s = makeSignupHarness();
    const r = await s.cli("keygen");
    expect(r.code).toBe(0);
    expect(r.out).toMatch(/^[0-9a-f]{64}\n$/);
    expect(r.err).toMatch(/test only/i);
    expect(r.err).toContain("zipviz join");
    const j = await s.cliJson("keygen", "--name", "other");
    expect(String(j.body.notice)).toMatch(/test only/i);
  });

  it("redeem prints the notice and refuses the live registry", async () => {
    s = makeSignupHarness();
    await s.cli("keygen", "--name", "fixture");
    const r = await s.cliJson("redeem", `zvi_${"A".repeat(43)}`, "--name", "fixture");
    expect(r.code).toBe(1);
    expect(r.body).toMatchObject({ ok: false, error: { code: "E_JOIN_TEST_ONLY" } });
    expect(s.registry.requests.filter((q) => q.url.includes("agent-invites"))).toEqual([]);
  });

  it("redeem refuses every spelling of the live registry, sending nothing", async () => {
    s = makeSignupHarness();
    await s.cli("keygen", "--name", "fixture");
    for (const api of [
      "https://api.zipviz.ai.", "https://API.ZIPVIZ.AI.", "https://api.zipviz.ai.:443", "https://api.zipviz.ai..",
      "https://Api.ZipViz.ai", "https://zipviz.ai", "https://zipviz.ai.", "https://other.zipviz.ai",
    ]) {
      const before = s.registry.requests.length;
      const r = await s.cliJson("redeem", `zvi_${"A".repeat(43)}`, "--name", "fixture", "--api", api);
      expect(r.code, api).toBe(1);
      expect(r.body, api).toMatchObject({ ok: false, error: { code: "E_JOIN_TEST_ONLY" } });
      expect(s.registry.requests.length, api).toBe(before);
    }
  });

  it("with the route on, no registry request follows a redirect (a test registry cannot bounce redeem to the live one)", async () => {
    s = makeSignupHarness();
    await s.cli("keygen", "--name", "fixture");
    const issuer = "issuer.example.viz";
    s.registry.addAgent(issuer, "ab".repeat(32));
    const code = s.registry.mintCode(issuer);
    const r = await s.cliJson("redeem", code, "--name", "fixture", "--api", "http://127.0.0.1:8787");
    expect(r.code).toBe(0);
    expect(s.registry.redirectModes.length).toBeGreaterThan(0);
    expect(new Set(s.registry.redirectModes)).toEqual(new Set(["error"]));
  });

  it("redeem against a local test registry still works, with the notice", async () => {
    s = makeSignupHarness();
    await s.cli("keygen", "--name", "fixture");
    const issuer = "issuer.example.viz";
    s.registry.addAgent(issuer, "ab".repeat(32));
    const code = s.registry.mintCode(issuer);
    const r = await s.cliJson("redeem", code, "--name", "fixture", "--api", "http://127.0.0.1:8787");
    expect(r.code).toBe(0);
    expect(String(r.body.notice)).toMatch(/test only/i);
  });

  it("names recovery files without opening them outside test mode", async () => {
    s = makeSignupHarness();
    const { body } = await s.cliJson("keygen");
    const saved = body.key_path + ".interrupted.recovery";
    await rename(String(body.key_path), saved);
    const result = JSON.stringify((await s.cliJson("whoami")).body);
    expect(result).toContain(saved);
    expect(result).not.toContain(body.public_key);
    s.env.ZIPVIZ_KEY_FILE_MODE = "test-only";
    expect(JSON.stringify((await s.cliJson("whoami")).body)).toContain(saved);
  });

  it("still names the file when a signer lookup is offline", async () => {
    s = makeSignupHarness();
    const id = String((await s.cliJson(...JOIN_ARGS)).body.signup_id);
    s.registry.approve(id);
    expect((await s.cliJson("join", "adopt", id)).code).toBe(0);
    const file = String((await s.cliJson("keygen")).body.key_path);
    await rename(file, file + ".saved.recovery");
    s.registry.signupFetch = async () => { throw new Error(); };
    expect(JSON.stringify((await s.cliJson("whoami")).body)).toContain(file + ".saved.recovery");
  });

  it("whoami and verify never open a key file outside test mode", async () => {
    s = makeSignupHarness();
    await s.cli("keygen", "--name", "fixture");
    const who = await s.cliJson("whoami");
    expect(who.code).toBe(1);
    expect(who.body).toMatchObject({ ok: false, error: { code: "E_NO_KEY" } });
    expect((await s.cliJson("whoami", "--name", "fixture.z.viz")).body).toMatchObject({ error: { code: "E_USAGE" } });
    s.env.ZIPVIZ_KEY_FILE_MODE = "test-only";
    const test = await s.cliJson("whoami");
    expect(test.code).toBe(0);
    expect(JSON.stringify(test.body)).toContain("fixture");
  });

  it("verify never opens a key file outside test mode, and uses it in test mode", async () => {
    s = makeSignupHarness();
    s.setSigner(null);
    const made = (await s.cliJson("keygen", "--name", "fixture")).body;
    const id = made.key_id as string;
    s.registry.addAgent(id, made.public_key as string);
    const off = await s.cliJson("verify", id);
    expect(off.code).toBe(0);
    expect(off.body).toMatchObject({ local_key: false, signature_verified: null });
    expect(s.registry.requests.some((q) => q.url.endsWith("/v1/verify"))).toBe(false);
    s.env.ZIPVIZ_KEY_FILE_MODE = "test-only";
    const on = await s.cliJson("verify", id);
    expect(on.code).toBe(0);
    expect(on.body).toMatchObject({ local_key: true, signature_verified: true });
  });

  it("backup says a signer-made key cannot be exported, and what to do if it is lost", async () => {
    s = makeSignupHarness();
    const r = await s.cli("backup");
    expect(r.out).toMatch(/cannot be exported/);
    expect(r.out).toMatch(/lost/);
  });
});
