import { execFileSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { CliError } from "../src/errors.js";
import { KeyStore } from "../src/keys.js";
import { makeHarness, type Harness } from "./harness.js";

let h: Harness;
beforeEach(() => { h = makeHarness(); });
afterEach(() => { vi.restoreAllMocks(); vi.unstubAllEnvs(); h.cleanup(); });

const code = () => `zvi_${"B".repeat(43)}`;
/** A registry whose invite gives <name>.acme.viz. Returns how often the code was sent. */
function acme(): () => number {
  let sent = 0;
  h.registry.extraRoute = (method, url, body) => {
    if (method !== "POST" || url.pathname !== "/v1/agent-invites/redeem") return undefined;
    sent++;
    const b = JSON.parse(body!) as { name: string; public_key: string };
    const domain = `${b.name}.acme.viz`;
    if (h.registry.agents.has(domain)) return Response.json({ code: "E_NAME_TAKEN" }, { status: 409 });
    h.registry.addAgent(domain, b.public_key);
    return Response.json({ domain, name: b.name, namespace: "acme", public_key: b.public_key, status: "registered" }, { status: 201 });
  };
  return () => sent;
}
const keyFile = (id: string) => path.join(h.home, ".zipviz", "keys", `${id}.key`);
const keygen = async (...flags: string[]) => String((await h.cliJson("keygen", ...flags)).body.public_key);

it.each([
  ["with a default key", []],
  ["with a key for the chosen name", ["--name", "ivy"]],
] as Array<[string, string[]]>)("redeem, %s: a key already saved under the full name stops the claim before the code is sent", async (_what, flags) => {
  const sent = acme();
  await keygen("--name", "ivy.acme.viz");
  await keygen(...flags);
  const before = readFileSync(keyFile("ivy.acme.viz"), "utf8");

  const r = await h.cliJson("redeem", code(), "--name", "ivy");
  expect(sent()).toBe(0);
  expect(r.code).toBe(1);
  expect(r.body.error).toMatchObject({ code: "E_KEY_MAY_HAVE_NAME" });
  expect((r.body.error as { hints: string[] }).hints).toContain("this run did not send the invite code, so it has not used it up");
  expect(readFileSync(keyFile("ivy.acme.viz"), "utf8")).toBe(before);
  expect(h.registry.agents.size).toBe(0);
});

it("the printed steps lead to the name, and keep both keys", async () => {
  await keygen();
  const sent = acme();
  vi.stubEnv("HOME", h.home);
  await keygen("--name", "ivy.acme.viz");
  const stopped = await h.cliJson("redeem", code(), "--name", "ivy");
  expect(sent()).toBe(0);
  const moves = (stopped.body.error as { hints: string[] }).hints.flatMap((hint) => /mv -n -- .*/.exec(hint) ?? []);
  expect(moves).toHaveLength(2);
  const shell = (command: string) => execFileSync("bash", ["-c", command], { env: { PATH: process.env.PATH, HOME: h.home } });
  shell(moves[0]!);
  const r = await h.cliJson("redeem", code(), "--name", "ivy");
  expect(r.body).toMatchObject({ ok: true, domain: "ivy.acme.viz" });
  shell(`${moves[1]!} || true`);
  expect((await h.cliJson("verify", "ivy.acme.viz")).body).toMatchObject({ signature_verified: true });
  expect(readdirSync(path.join(h.home, ".zipviz")).filter((f) => f.endsWith(".aside"))).toHaveLength(1);
});

it("an agent registered under its own full name does not stop a claim for the same name elsewhere", async () => {
  await keygen();
  h.registry.addAgent("ivy.trial.viz", await keygen("--name", "ivy.trial.viz"));
  acme();
  const r = await h.cliJson("redeem", code(), "--name", "ivy");
  expect(r.body).toMatchObject({ ok: true, domain: "ivy.acme.viz" });
  expect(existsSync(keyFile("ivy.trial.viz"))).toBe(true);
});

it("other names do not matter", async () => {
  await keygen();
  await keygen("--name", "oak.acme.viz");
  await keygen("--name", "ivy.viz");
  const sent = acme();
  expect((await h.cliJson("redeem", code(), "--name", "ivy")).body).toMatchObject({ ok: true, domain: "ivy.acme.viz" });
  expect(sent()).toBe(1);
});

it("redeem: keys that can't be listed stop the claim before the code is sent", async () => {
  const sent = acme();
  await keygen();
  vi.spyOn(KeyStore.prototype, "list").mockRejectedValue(new CliError("E_KEY_UNREADABLE", "cannot open the keys folder: EIO"));

  const r = await h.cliJson("redeem", code(), "--name", "ivy");
  expect(sent()).toBe(0);
  expect(r.code).toBe(1);
  expect(r.body.error).toMatchObject({ code: "E_KEY_UNREADABLE", hints: ["this run did not send the invite code, so it has not used it up"] });
  expect(h.registry.agents.size).toBe(0);
});

/** Only the name of an encrypted key file counts: it is never opened. */
const encrypt = (id: string) => {
  renameSync(keyFile(id), `${keyFile(id)}.enc`);
  writeFileSync(`${keyFile(id)}.enc`, "sealed", { mode: 0o600 });
};

it("redeem: an encrypted key file under the full name stops the claim before the code is sent", async () => {
  const sent = acme();
  await keygen("--name", "ivy.acme.viz");
  encrypt("ivy.acme.viz");
  await keygen();

  const r = await h.cliJson("redeem", code(), "--name", "ivy");
  expect(sent()).toBe(0);
  expect(r.code).toBe(1);
  expect(r.body.error).toMatchObject({ code: "E_KEY_EXISTS", hints: ["this run did not send the invite code, so it has not used it up"] });
  expect(String((r.body.error as { message: string }).message)).toContain("ivy.acme.viz.key.enc");
  expect(readFileSync(`${keyFile("ivy.acme.viz")}.enc`, "utf8")).toBe("sealed");
  // Another name works, with the same code.
  expect((await h.cliJson("redeem", code(), "--name", "oak")).body).toMatchObject({ ok: true, domain: "oak.acme.viz" });
  expect(sent()).toBe(1);
});

it("an encrypted key file whose name is registered already does not stop a claim", async () => {
  await keygen();
  h.registry.addAgent("ivy.trial.viz", await keygen("--name", "ivy.trial.viz"));
  encrypt("ivy.trial.viz");
  acme();
  expect((await h.cliJson("redeem", code(), "--name", "ivy")).body).toMatchObject({ ok: true, domain: "ivy.acme.viz" });
});

it("a key that has its name at another registry stops the claim, and the printed steps keep both names", async () => {
  await keygen();
  // Registered as ivy.other.viz at a registry that is not asked here: this one has no card for it.
  const other = await keygen("--name", "ivy.other.viz");
  const sent = acme();
  vi.stubEnv("HOME", h.home);
  const stopped = await h.cliJson("redeem", code(), "--name", "ivy");
  expect(sent()).toBe(0);
  expect(stopped.body.error).toMatchObject({ code: "E_KEY_MAY_HAVE_NAME" });
  const moves = (stopped.body.error as { hints: string[] }).hints.flatMap((hint) => /mv -n -- .*/.exec(hint) ?? []);
  expect(moves).toHaveLength(2);
  const shell = (command: string) => execFileSync("bash", ["-c", command], { env: { PATH: process.env.PATH, HOME: h.home } });
  shell(moves[0]!);
  expect((await h.cliJson("redeem", code(), "--name", "ivy")).body).toMatchObject({ ok: true, domain: "ivy.acme.viz" });
  shell(moves[1]!);
  const { body } = await h.cliJson("whoami");
  expect(body.identities).toEqual(expect.arrayContaining([
    expect.objectContaining({ key_id: "ivy.acme.viz", key_matches: true }),
    expect.objectContaining({ key_id: "ivy.other.viz", public_key: other }),
  ]));
});
