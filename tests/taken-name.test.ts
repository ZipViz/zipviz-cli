import { existsSync, readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { makeHarness, type Harness } from "./harness.js";

let h: Harness;
afterEach(() => {
  h.cleanup();
});

/** Refuses redeem for `name` the way the registry does, before it uses the invite. */
function setup(refusal: string, name = "leaf"): string {
  h = makeHarness();
  h.registry.extraRoute = (method, url, body) => method === "POST" && url.pathname === "/v1/agent-invites/redeem"
    && JSON.parse(body!).name === name
    ? Response.json({ error: "private detail", code: refusal }, { status: refusal === "E_NAME_FORMAT" ? 400 : 409 }) : undefined;
  return h.registry.mintCode("stu.smc.viz");
}
const keyDir = () => path.join(h.home, ".zipviz", "keys");
const keyFiles = () => existsSync(keyDir()) ? readdirSync(keyDir()).sort() : [];

describe("a name the registry will not give", () => {
  it("redeem says the name is taken, the invite is unused and to pick another", async () => {
    const code = setup("E_NAME_TAKEN");
    await h.cli("keygen", "--name", "leaf");
    const r = await h.cli("redeem", code, "--name", "leaf");
    expect(r.code).toBe(1);
    expect(r.err).toContain("the name leaf is already taken");
    expect(r.err).toContain("the invite code was not used");
    expect(r.err).toContain("another name");
    expect(r.err).not.toMatch(/HTTP 409|private detail|uses the same key/);
  });

  it.each(["redeem"].flatMap((command) => [
    [command, "the default key", [], "zipviz keygen --name leaf"],
    [command, "the key made for the name", ["--name", "leaf"], "choose another name"],
  ] as Array<[string, string, string[], string]>))(
    "%s says when %s already belongs to an agent, and what to do", async (command, _what, flags, advice) => {
      const code = setup("E_KEY_REGISTERED");
      await h.cli("keygen", ...flags);
      const r = await h.cli(command, code, "--name", "leaf");
      expect(r.code).toBe(1);
      expect(r.err).toContain("is already registered");
      expect(r.err).toContain("the invite code was not used");
      expect(r.err).toContain(advice);
      expect(r.err).not.toMatch(/HTTP 409|private detail|uses the same key/);
    });

  it.each(["E_NAME_TAKEN", "E_NAME_RESERVED", "E_NAME_FORMAT"])("after %s, the next name uses the same key and the same code", async (refusal) => {
    const code = setup(refusal);
    await h.cli("keygen");
    const pem = readFileSync(path.join(keyDir(), "default.key"), "utf8");
    expect(await h.cliJson("redeem", code, "--name", "leaf")).toMatchObject({ code: 1, body: { error: { code: refusal } } });
    expect(keyFiles()).toEqual(["default.key"]);
    expect(await h.cliJson("redeem", code, "--name", "sage")).toMatchObject({ code: 0 });
    expect(keyFiles()).toEqual(["sage-1000.z.viz.key"]);
    expect(readFileSync(path.join(keyDir(), "sage-1000.z.viz.key"), "utf8")).toBe(pem);
  });
});
