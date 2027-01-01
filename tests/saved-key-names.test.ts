import { existsSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { makeHarness, type Harness } from "./harness.js";

let h: Harness;
beforeEach(() => { h = makeHarness(); acme(); });
afterEach(() => h.cleanup());

const json = (body: unknown, status = 200) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
/** An invite gives exactly <chosen name>.<the issuer's part>.viz, as the registry does now. */
function acme() {
  h.registry.extraRoute = (method, url, body) => {
    if (method !== "POST" || !url.pathname.endsWith("/redeem")) return undefined;
    const b = JSON.parse(body!) as { name: string; public_key: string };
    const domain = `${b.name}.acme.viz`;
    if (h.registry.agents.has(domain)) return json({ error: "name is taken", code: "E_NAME_TAKEN" }, 409);
    if ([...h.registry.agents.values()].some((a) => a.public_key === b.public_key)) return json({ error: "public key is already registered", code: "E_KEY_REGISTERED" }, 409);
    h.registry.addAgent(domain, b.public_key);
    return json({ domain, name: b.name, namespace: "acme", public_key: b.public_key, status: "registered" }, 201);
  };
}
const keyFile = (id: string) => path.join(h.home, ".zipviz", "keys", `${id}.key`);
const pem = (id: string) => readFileSync(keyFile(id), "utf8");
const files = () => readdirSync(path.join(h.home, ".zipviz", "keys")).sort();
const note = (id: string) => path.join(h.home, ".zipviz", `${id}.claims.json`);

/** As version 0.1.0 leaves it: the invite is used, the key keeps its old name, and there is no note about it. */
async function registeredByOlderVersion(...args: string[]): Promise<string> {
  const { body } = await h.cliJson("keygen", ...args);
  const id = String(body.key_id);
  rmSync(note(id), { force: true });
  h.registry.addAgent("leaf.acme.viz", String(body.public_key));
  return id;
}

describe("a key whose registered name was never saved", () => {
  it.each([[[]], [["--name", "leaf"]]])("keygen %j --force stops, and --lose-name replaces it", async (args) => {
    const id = await registeredByOlderVersion(...args);
    const before = pem(id);
    const { code, body } = await h.cliJson("keygen", ...args, "--force");
    expect(pem(id)).toBe(before);
    expect(code).toBe(1);
    expect(body).toMatchObject({ error: { code: "E_NAME_AT_RISK" } });
    const hints = (body.error as { hints: string[] }).hints;
    expect(hints[0]).toContain("zipviz whoami --name <full name>");
    expect(hints.at(-1)).toBe("to replace it all the same, add --lose-name");
    // What it says works, and the old entry can go then.
    expect((await h.cliJson("whoami", "--name", "leaf.acme.viz")).body).toMatchObject({ ok: true, finished: ["leaf.acme.viz"] });
    expect(pem("leaf.acme.viz")).toBe(before);
    expect((await h.cliJson("keygen", ...args, "--force", "--lose-name")).body).toMatchObject({ ok: true });
    expect(pem("leaf.acme.viz")).toBe(before);
  });

  it("whoami --name saves a key made with keygen --name under the name, and takes nothing away", async () => {
    await registeredByOlderVersion("--name", "leaf");
    const before = pem("leaf.z.viz");
    const { code, body } = await h.cliJson("whoami", "--name", "leaf.acme.viz");
    expect(body).toMatchObject({ ok: true, finished: ["leaf.acme.viz"] });
    expect(code).toBe(0);
    expect(files()).toEqual(["leaf.acme.viz.key", "leaf.z.viz.key"]);
    expect(pem("leaf.acme.viz")).toBe(before);
    expect(pem("leaf.z.viz")).toBe(before);
    expect((await h.cliJson("verify", "leaf.acme.viz")).body).toMatchObject({ signature_verified: true });
    expect((await h.cliJson("whoami", "--name", "leaf.acme.viz")).body).not.toHaveProperty("finished");
  });

  it("another chosen name is not saved that way", async () => {
    const id = await registeredByOlderVersion("--name", "sage");
    expect((await h.cliJson("whoami", "--name", "leaf.acme.viz")).body).toMatchObject({ error: { code: "E_KEY_MISMATCH" } });
    expect(files()).toEqual([`${id}.key`]);
  });
});

describe("keygen --force on a key that no name depends on", () => {
  it.each([[[]], [["--name", "leaf"]]])("keygen %j --force works, also after a refused code", async (args) => {
    await h.cli("keygen", ...args);
    expect((await h.cliJson("keygen", ...args, "--force")).body).toMatchObject({ ok: true });
    h.registry.addAgent("leaf.acme.viz", "ee".repeat(32));
    expect((await h.cliJson("redeem", h.registry.mintCode("a.smc.viz"), "--name", "leaf")).body).toMatchObject({ error: { code: "E_NAME_TAKEN" } });
    expect((await h.cliJson("keygen", ...args, "--force")).body).toMatchObject({ ok: true });
  });

  it.each([[[]], [["--name", "leaf"]]])("keygen %j --force stops after the registry said that the key has a name", async (args) => {
    const { body } = await h.cliJson("keygen", ...args);
    h.registry.addAgent("other.acme.viz", String(body.public_key));
    expect((await h.cliJson("redeem", h.registry.mintCode("a.smc.viz"), "--name", "leaf")).body).toMatchObject({ error: { code: "E_KEY_REGISTERED" } });
    expect((await h.cliJson("keygen", ...args, "--force")).body).toMatchObject({ error: { code: "E_NAME_AT_RISK" } });
  });

  it("a key with a full name that this registry doesn't list stops: another registry may", async () => {
    await h.cli("keygen", "--name", "leaf.acme.viz");
    const before = pem("leaf.acme.viz");
    expect((await h.cliJson("keygen", "--name", "leaf.acme.viz", "--force")).body).toMatchObject({ error: { code: "E_NAME_AT_RISK" } });
    expect(pem("leaf.acme.viz")).toBe(before);
  });
});

describe("a lost answer and a registry that gives exactly the chosen name", () => {
  async function lost() {
    await h.cli("keygen");
    const answers = h.registry.fetch;
    h.registry.fetch = async (input, init) => {
      const res = await answers(input, init);
      if (String(input).endsWith("/redeem")) throw new TypeError("fetch failed");
      return res;
    };
    await h.cli("redeem", h.registry.mintCode("a.smc.viz"), "--name", "leaf");
    h.registry.fetch = answers;
    expect(h.registry.agents.has("leaf.acme.viz")).toBe(true);
  }

  it("without another name from that issuer here, only whoami --name finishes", async () => {
    await lost();
    expect((await h.cliJson("whoami")).body).not.toHaveProperty("finished");
    expect((await h.cliJson("whoami", "--name", "leaf.acme.viz")).body).toMatchObject({ finished: ["leaf.acme.viz"] });
  });

  it("with one, whoami finds it alone", async () => {
    h.registry.addAgent("boss.acme.viz", String((await h.cliJson("keygen", "--name", "boss.acme.viz")).body.public_key));
    await lost();
    expect((await h.cliJson("whoami")).body).toMatchObject({ finished: ["leaf.acme.viz"] });
  });
});

it("messages about an encrypted key file name no other version or switch", async () => {
  await h.cli("keygen");
  writeFileSync(`${keyFile("leaf.z.viz")}.enc`, "placeholder", { mode: 0o600 });
  writeFileSync(path.join(h.home, ".zipviz", "keys", "sage.z.viz.ref"), "placeholder", { mode: 0o600 });
  const said = (await Promise.all([["doctor"], ["backup"], ["keygen", "--name", "leaf"]].map((c) => h.cli(...c)))).map((r) => r.out + r.err).join("\n");
  expect(said).toContain("leaf.z.viz.key.enc");
  expect(said).not.toMatch(/custody|ZIPVIZ_BETA|key export/);
  expect(existsSync(keyFile("leaf.z.viz"))).toBe(false);
});
