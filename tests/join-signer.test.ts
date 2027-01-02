// Acceptance tests: `zipviz join` signs up through the local signer,
// falls back only to the OS password store, and never writes a
// private key to disk. Fake signer, fake store, fake registry; test identities
// only. Off by default: see join-off.test.ts.
import { createHash, generateKeyPairSync } from "node:crypto";
import { existsSync, mkdirSync, readFileSync, symlinkSync } from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import {
  JOIN_ARGS, OWNER_EMAIL, STORE_JOIN_ARGS, FakeSigner, anyKeyOnDisk, filesUnder, makeSignupHarness, rawPublic, secretEncodings,
  type SignupHarness,
} from "./signup-helpers.js";
import { chooseSignUpRoute, OsStore, OsStoreError, ROUTE_MESSAGES } from "../src/signup/os-store.js";
import { USAGE_SIGNER_ROUTE } from "../src/main.js";

let h: SignupHarness;
afterEach(() => h?.cleanup());

const zipviz = () => path.join(h.home, ".zipviz");
const startBody = (i = 0) => JSON.parse(h.registry.startBodies[i]!) as Record<string, unknown>;

describe("zipviz join through the local signer", () => {
  it("starts the sign-up, prints the approval link, code and key fingerprint, and writes no private key", async () => {
    h = makeSignupHarness();
    const r = await h.cli(...JOIN_ARGS);
    expect(r.code).toBe(0);
    expect(r.out).toContain("https://zipviz.ai/approve/BCDF-GHJK");
    expect(r.out).toContain("BCDF-GHJK");
    const key = h.signer!.made[0]!;
    const id = createHash("sha256").update(Buffer.from(rawPublic(key), "hex")).digest("hex");
    const fp = id.slice(0, 16).match(/.{4}/g)!.join(" ");
    expect(r.out).toContain(fp);
    // The signer made the key; nothing under ~/.zipviz holds it, and no key file exists.
    expect(anyKeyOnDisk(h.home, h.signer!.made)).toBe(false);
    expect(existsSync(path.join(zipviz(), "keys"))).toBe(false);
    expect(filesUnder(h.home)).toEqual([]);
  });

  it("reports the signer's custody and a signer label, bound into the signed request", async () => {
    h = makeSignupHarness({ signer: new FakeSigner("server-signer") });
    const r = await h.cliJson(...JOIN_ARGS);
    expect(r.code).toBe(0);
    expect(r.body).toMatchObject({
      ok: true, route: "signer", custody_reported: "server-signer", state: "pending",
      approval_url: "https://zipviz.ai/approve/BCDF-GHJK", user_code: "BCDF-GHJK",
    });
    expect(r.body.key_fingerprint).toMatch(/^[0-9a-f]{4} [0-9a-f]{4} [0-9a-f]{4} [0-9a-f]{4}$/);
    const body = startBody();
    expect(body.custody_reported).toBe("server-signer");
    expect(body.platform_ref).toMatchObject({ kind: "signer-label" });
    expect((body.proof as Record<string, unknown>).public_key).toBe(rawPublic(h.signer!.made[0]!));
    // The start hint the signer saw carries public data only.
    const hint = JSON.parse(h.signer!.hints[0]!) as Record<string, unknown>;
    expect(hint).toEqual({ v: 1, type: "zipviz.signup.hint", platform: "mcp", action: "register", wanted_name: "fixture" });
    expect(h.signer!.hints[0]).not.toContain(OWNER_EMAIL);
  });

  it("refuses to send a request the signer signed with a key it did not report", async () => {
    h = makeSignupHarness();
    h.signer!.lie = true;
    const r = await h.cliJson(...JOIN_ARGS);
    expect(r.code).toBe(1);
    expect(r.body).toMatchObject({ ok: false, error: { code: "E_JOIN_SIGNER" } });
    expect(h.registry.startBodies).toEqual([]);
  });

  it("signs a fresh request when the registry says the clock is stale", async () => {
    h = makeSignupHarness();
    h.registry.staleStarts = 1;
    const r = await h.cliJson(...JOIN_ARGS);
    expect(r.code).toBe(0);
    expect(h.registry.startBodies).toHaveLength(2);
  });

  it("does not offer the store route when a signer is present, even with a store and its switch on", async () => {
    h = makeSignupHarness();
    h.setStoreAvailable(true);
    const r = await h.cliJson(...JOIN_ARGS);
    expect(r.code).toBe(0);
    expect(r.body.route).toBe("signer");
    expect(h.store.calls).toEqual([]);
    expect(r.err).not.toContain("[COPY NEEDED]");
  });

  it("validates input before asking the signer for a key", async () => {
    h = makeSignupHarness();
    for (const bad of [
      ["join", "--name", "Bad_Name", "--email", OWNER_EMAIL, "--runtime", "other"],
      ["join", "--name", "fixture-1234", "--email", OWNER_EMAIL, "--runtime", "other"],
      ["join", "--name", "fixture", "--email", "not-an-address", "--runtime", "other"],
      ["join", "--name", "fixture", "--email", OWNER_EMAIL, "--runtime", "nope"],
      ["join", "--name", "fixture", "--runtime", "other"],
    ]) {
      const r = await h.cliJson(...bad);
      expect(r.code).toBe(2);
      expect(r.body).toMatchObject({ ok: false, error: { code: "E_USAGE" } });
    }
    expect(h.signer!.calls).toEqual([]);
    expect(h.registry.startBodies).toEqual([]);
  });
});

describe("zipviz join through the OS password store (no signer)", () => {
  for (const platform of ["linux", "win32"] as const) {
    it(`${platform}: signs up through the store, says it is the weaker route, reports os-store, writes no key file`, async () => {
      h = makeSignupHarness({ signer: null, platform });
      const r = await h.cliJson(...STORE_JOIN_ARGS);
      expect(r.code).toBe(0);
      expect(r.body).toMatchObject({ ok: true, route: "os-store", custody_reported: "os-store" });
      expect(String(r.body.route_note)).toMatch(/weaker route/);
      expect(r.body.warning).toBe("[COPY NEEDED]");
      expect(startBody().custody_reported).toBe("os-store");
      const keys = h.store.keys();
      expect(keys).toHaveLength(1);
      expect((startBody().proof as Record<string, unknown>).public_key).toBe(rawPublic(keys[0]!));
      expect(anyKeyOnDisk(h.home, keys)).toBe(false);
      expect(existsSync(path.join(zipviz(), "keys"))).toBe(false);
      // The secret only ever went to the store tool on its standard input.
      const needles = secretEncodings(keys[0]!);
      for (const call of h.store.calls) {
        const visible = [call.file, ...call.args, ...Object.values(call.env)].join("\n");
        const decoded = platform === "win32" ? Buffer.from(call.args[call.args.length - 1]!, "base64").toString("utf16le") : "";
        for (const n of needles) {
          expect(visible).not.toContain(n);
          expect(decoded).not.toContain(n);
        }
      }
      for (const b of h.registry.startBodies) for (const n of needles) expect(b).not.toContain(n);
      for (const n of needles) expect(JSON.stringify(r.body) + r.err).not.toContain(n);
    });
  }

  it("without --accept-store-warning and no terminal, shows the warning, makes no key and sends nothing", async () => {
    h = makeSignupHarness({ signer: null });
    const r = await h.cliJson(...JOIN_ARGS);
    expect(r.code).toBe(1);
    expect(r.body).toMatchObject({ ok: false, error: { code: "E_JOIN_STORE_WARNING" } });
    const message = String((r.body.error as Record<string, unknown>).message);
    expect(message).toContain("[COPY NEEDED]");
    expect(message).toContain("--accept-store-warning");
    expect(message).toMatch(/Nothing was saved/);
    expect(h.store.calls).toEqual([]);
    expect(h.registry.startBodies).toEqual([]);
    expect(filesUnder(h.home)).toEqual([]);
  });

  it("at a terminal, prints the warning and asks for a typed yes before the key is made", async () => {
    h = makeSignupHarness({ signer: null });
    const asked: Array<{ question: string; storeCalls: number; sent: number }> = [];
    h.setAsk(async (question) => { asked.push({ question, storeCalls: h.store.calls.length, sent: h.registry.startBodies.length }); return "yes"; });
    const r = await h.cli(...JOIN_ARGS);
    expect(r.code, r.err).toBe(0);
    expect(asked).toHaveLength(1);
    expect(asked[0]).toMatchObject({ storeCalls: 0, sent: 0 });
    expect(asked[0]!.question).toMatch(/yes/);
    expect(r.err.indexOf("[COPY NEEDED]")).toBeGreaterThanOrEqual(0);
    expect(h.store.entries.size).toBe(1);
  });

  it.each(["no", "y", "YES please", ""])("at a terminal, the answer %j is not a yes: nothing is made or sent", async (answer) => {
    h = makeSignupHarness({ signer: null });
    h.setAsk(async () => answer);
    const r = await h.cliJson(...JOIN_ARGS).catch(() => null);
    // --json never prompts: the JSON caller gets the warning as an error.
    expect(r!.body).toMatchObject({ ok: false, error: { code: "E_JOIN_STORE_WARNING" } });
    const human = await h.cli(...JOIN_ARGS);
    expect(human.code).toBe(1);
    expect(human.err).toMatch(/Nothing was saved/);
    expect(h.store.calls).toEqual([]);
    expect(h.registry.startBodies).toEqual([]);
  });

  it("human output says in plain words that this is the weaker route", async () => {
    h = makeSignupHarness({ signer: null });
    const r = await h.cli(...STORE_JOIN_ARGS);
    expect(r.code).toBe(0);
    expect(r.out + r.err).toMatch(/weaker route/);
    expect(r.out + r.err).toContain("os-store");
  });

  it("no signer and no store: exit 1 with the plain message, nothing written", async () => {
    h = makeSignupHarness({ signer: null });
    h.setStoreAvailable(false);
    const r = await h.cliJson(...JOIN_ARGS);
    expect(r.code).toBe(1);
    expect(r.body).toMatchObject({ ok: false, error: { code: "E_ROUTE_NO_KEYRING", message: ROUTE_MESSAGES.E_ROUTE_NO_KEYRING } });
    const human = await h.cli(...JOIN_ARGS);
    expect(human.code).toBe(1);
    expect(human.err).toContain(ROUTE_MESSAGES.E_ROUTE_NO_KEYRING);
    expect(h.store.calls).toEqual([]);
    expect(h.registry.startBodies).toEqual([]);
    expect(filesUnder(h.home)).toEqual([]);
  });

  it("no signer and the store route switched off: exit 1, E_ROUTE_OFF, store never probed", async () => {
    h = makeSignupHarness({ signer: null });
    h.env.ZIPVIZ_OS_STORE_ROUTE = undefined;
    const r = await h.cliJson(...JOIN_ARGS);
    expect(r.code).toBe(1);
    expect(r.body).toMatchObject({ ok: false, error: { code: "E_ROUTE_OFF" } });
    expect(h.store.calls).toEqual([]);
  });

  it("macOS without a signer waits for the Mac app", async () => {
    h = makeSignupHarness({ signer: null });
    h.setPlatform("darwin");
    const r = await h.cliJson(...JOIN_ARGS);
    expect(r.code).toBe(1);
    expect(r.body).toMatchObject({ ok: false, error: { code: "E_ROUTE_MAC_APP" } });
  });

  it("a store that refuses stops with its own code and sends nothing", async () => {
    h = makeSignupHarness({ signer: null });
    h.store.refuseWrite = true;
    const r = await h.cliJson(...STORE_JOIN_ARGS);
    expect(r.code).toBe(1);
    expect(r.body).toMatchObject({ ok: false, error: { code: "E_STORE_REFUSED" } });
    expect(h.registry.startBodies).toEqual([]);
  });

  it("never falls back to a key file, even in key-file test mode", async () => {
    h = makeSignupHarness({ signer: null });
    h.setStoreAvailable(false);
    h.env.ZIPVIZ_KEY_FILE_MODE = "test-only";
    const r = await h.cliJson(...JOIN_ARGS);
    expect(r.code).toBe(1);
    expect(filesUnder(h.home)).toEqual([]);
  });
});

describe("join status and adopt", () => {
  it("signer: adopt checks the registry, hands the name to the signer, and whoami and verify read the signer", async () => {
    h = makeSignupHarness();
    const start = await h.cliJson(...JOIN_ARGS);
    const id = String(start.body.signup_id);
    expect((await h.cliJson("join", "status", id)).body).toMatchObject({ ok: true, state: "pending" });
    const early = await h.cliJson("join", "adopt", id);
    expect(early.code).toBe(1);
    const domain = h.registry.approve(id);
    const adopt = await h.cliJson("join", "adopt", id);
    expect(adopt.code).toBe(0);
    expect(adopt.body).toMatchObject({ ok: true, state: "adopted", domain, route: "signer" });
    expect(h.signer!.calls).toContain(`adopt:${domain}`);
    // Public record only: no private key anywhere on disk.
    expect(anyKeyOnDisk(h.home, h.signer!.made)).toBe(false);

    const who = await h.cliJson("whoami");
    expect(who.code).toBe(0);
    expect(who.body.identities).toEqual([
      expect.objectContaining({ domain, route: "signer", public_key: rawPublic(h.signer!.made[0]!), key_matches: true }),
    ]);
    expect(h.signer!.calls).toContain(`binding:${domain}`);

    const v = await h.cliJson("verify", domain);
    expect(v.code).toBe(0);
    expect(v.body).toMatchObject({ local_key: true, signature_verified: true, route: "signer" });
    expect(h.signer!.calls).toContain(`sign:${domain}`);
  });

  it("keeps an unknown registry key separate from a signer mismatch", async () => {
    h = makeSignupHarness();
    const start = await h.cliJson(...JOIN_ARGS);
    const id = String(start.body.signup_id);
    const domain = h.registry.approve(id);
    expect((await h.cliJson("join", "adopt", id)).code).toBe(0);
    h.registry.extraRoute = () => Response.json({ name: domain });
    const who = await h.cliJson("whoami");
    expect(who.code).toBe(3);
    expect(who.body).toMatchObject({
      identities: [{ domain, registered: null, key_matches: null }],
      skipped: [{ key_id: domain, code: "E_UNEXPECTED_RESPONSE" }],
    });
  });

  it("store: adopt records the name, then whoami and verify use the store entry", async () => {
    h = makeSignupHarness({ signer: null });
    const start = await h.cliJson(...STORE_JOIN_ARGS);
    const id = String(start.body.signup_id);
    const domain = h.registry.approve(id);
    const adopt = await h.cliJson("join", "adopt", id);
    expect(adopt.code).toBe(0);
    expect(adopt.body).toMatchObject({ state: "adopted", domain, route: "os-store" });
    const record = filesUnder(path.join(zipviz(), "os-store-names"));
    expect(record).toHaveLength(1);
    expect(Object.keys(JSON.parse(readFileSync(record[0]!, "utf8"))).sort())
      .toEqual(["domain", "public_key", "schema_version", "signup_id"]);
    expect(anyKeyOnDisk(h.home, h.store.keys())).toBe(false);

    const who = await h.cliJson("whoami");
    expect(who.body.identities).toEqual([expect.objectContaining({ domain, route: "os-store", key_matches: true })]);
    const v = await h.cliJson("verify", domain);
    expect(v.body).toMatchObject({ local_key: true, signature_verified: true, route: "os-store" });
  });

  it("adopt refuses when the registry shows a different key for the name", async () => {
    h = makeSignupHarness();
    const id = String((await h.cliJson(...JOIN_ARGS)).body.signup_id);
    h.registry.approve(id);
    h.registry.lookupKeyOverride = rawPublic(generateKeyPairSync("ed25519").privateKey);
    const r = await h.cliJson("join", "adopt", id);
    expect(r.code).toBe(1);
    expect(r.body).toMatchObject({ ok: false, error: { code: "E_UNEXPECTED_RESPONSE" } });
    expect(h.signer!.calls.some((c) => c.startsWith("adopt:"))).toBe(false);
  });

  it("whoami with no adopted names says how to sign up", async () => {
    h = makeSignupHarness();
    const r = await h.cliJson("whoami");
    expect(r.code).toBe(1);
    expect(r.body).toMatchObject({ ok: false, error: { code: "E_NO_KEY" } });
    expect(String((r.body.error as Record<string, unknown>).message)).toContain("zipviz join");
  });
});

describe("same answers as the MCP tools on the shared route vectors", () => {
  const vectors = JSON.parse(readFileSync(path.join(__dirname, "..", "test-vectors", "os-store-route-v1.json"), "utf8")) as {
    route: Array<{ name: string; input: { platform: string; signer_installed: boolean; store_available: boolean; enabled: boolean };
      expect: { route: string; code?: string } }>;
    store_errors: Array<{ name: string; case: string; expect: string }>;
    forbidden_commands: string[];
  };

  it("uses the vector file shared with zipviz-mcp, unchanged", () => {
    const bytes = readFileSync(path.join(__dirname, "..", "test-vectors", "os-store-route-v1.json"));
    expect(createHash("sha256").update(bytes).digest("hex"))
      .toBe("bfaa04c262a4d2eed8c170adb11c6e9f471cf1d2785b7d4d0af80e25f2c7ea34");
  });

  for (const v of vectors.route) {
    it(`route: ${v.name}`, () => {
      const choice = chooseSignUpRoute({
        platform: v.input.platform, signerInstalled: v.input.signer_installed,
        storeAvailable: v.input.store_available, enabled: v.input.enabled,
      });
      expect(choice.route).toBe(v.expect.route);
      if (v.expect.code) expect(choice.route === "none" && choice.code).toBe(v.expect.code);
    });
  }

  for (const v of vectors.store_errors) {
    it(`store error: ${v.name}`, () => {
      h = makeSignupHarness({ signer: null });
      const tool = h.store;
      const account = "11111111-2222-4333-8444-555555555555";
      const { privateKey } = generateKeyPairSync("ed25519");
      let store = new OsStore({ platform: "linux", runner: tool.runner, env: {} });
      const attempt = (): void => {
        switch (v.case) {
          case "missing-tool": tool.missing = true; store.createSync(account, privateKey); break;
          case "refuse-read": store.createSync(account, privateKey); tool.refuseRead = true; store.publicKeySync(account); break;
          case "refuse-write": tool.refuseWrite = true; store.createSync(account, privateKey); break;
          case "bad-secret": store.createSync(account, privateKey); tool.badSecret = true; store.publicKeySync(account); break;
          case "registry-mismatch":
            store.createSync(account, privateKey);
            store = new OsStore({ platform: "linux", runner: tool.runner, env: {},
              expected: { [account]: rawPublic(generateKeyPairSync("ed25519").privateKey) } });
            store.publicKeySync(account); break;
          case "exists": store.createSync(account, privateKey); store.createSync(account, privateKey); break;
          case "darwin": new OsStore({ platform: "darwin", runner: tool.runner, env: {} }).createSync(account, privateKey); break;
          default: throw new Error(`unknown vector case ${v.case}`);
        }
      };
      let code: string | null = null;
      try { attempt(); } catch (e) { code = e instanceof OsStoreError ? e.code : "not an OsStoreError"; }
      expect(code).toBe(v.expect);
    });
  }

  it("the command line has none of the forbidden commands", async () => {
    h = makeSignupHarness();
    for (const word of vectors.forbidden_commands) {
      expect(USAGE_SIGNER_ROUTE).not.toMatch(new RegExp(`\\bkey ${word}\\b`));
      expect(USAGE_SIGNER_ROUTE).not.toMatch(new RegExp(`^\\s*zipviz ${word}\\b`, "m"));
      const r = await h.cliJson("key", word);
      expect(r.code).toBe(2);
      expect(r.body).toMatchObject({ ok: false, error: { code: "E_USAGE", message: "unknown command: key" } });
    }
    const help = await h.cli("--help");
    for (const word of vectors.forbidden_commands) expect(help.out).not.toMatch(new RegExp(`key ${word}`));
    expect(help.out).toContain("zipviz join");
  });
});

describe("name records on Windows, and names the CLI did not adopt", () => {
  it("win32: store adopt, whoami and verify work without POSIX owner checks", async () => {
    h = makeSignupHarness({ signer: null, platform: "win32" });
    const id = String((await h.cliJson(...STORE_JOIN_ARGS)).body.signup_id);
    const domain = h.registry.approve(id);
    expect((await h.cliJson("join", "adopt", id)).body).toMatchObject({ state: "adopted", domain, route: "os-store" });
    expect((await h.cliJson("whoami")).body.identities).toEqual([expect.objectContaining({ domain, key_matches: true })]);
    expect((await h.cliJson("verify", domain)).body).toMatchObject({ local_key: true, signature_verified: true, route: "os-store" });
  });

  for (const platform of ["linux", "win32"] as const) {
    it(`${platform}: a linked names folder is refused and nothing is written through it`, async () => {
      h = makeSignupHarness({ signer: null, platform });
      const id = String((await h.cliJson(...STORE_JOIN_ARGS)).body.signup_id);
      h.registry.approve(id);
      const elsewhere = path.join(h.home, "elsewhere");
      mkdirSync(elsewhere, { mode: 0o700 });
      mkdirSync(zipviz(), { mode: 0o700, recursive: true });
      symlinkSync(elsewhere, path.join(zipviz(), "os-store-names"));
      const r = await h.cliJson("join", "adopt", id);
      expect(r.code).toBe(1);
      expect(r.body).toMatchObject({ ok: false, error: { code: "E_NAMES_UNSAFE" } });
      expect(filesUnder(elsewhere)).toEqual([]);
    });
  }

  it("verify asks the installed signer about a name it holds even without a CLI record (adopted by the MCP tools)", async () => {
    h = makeSignupHarness();
    const signer = h.signer!;
    const { privateKey } = generateKeyPairSync("ed25519");
    signer.keys.set("held-1234.z.viz", privateKey);
    h.registry.addAgent("held-1234.z.viz", rawPublic(privateKey));
    const v = await h.cliJson("verify", "held-1234.z.viz");
    expect(v.body).toMatchObject({ local_key: true, signature_verified: true, route: "signer" });
  });

  it("a name the signer does not hold verifies without a local proof", async () => {
    h = makeSignupHarness();
    h.registry.addAgent("other-1234.z.viz", "ab".repeat(32));
    const v = await h.cliJson("verify", "other-1234.z.viz");
    expect(v.code).toBe(0);
    expect(v.body).toMatchObject({ local_key: false, signature_verified: null });
  });
});
