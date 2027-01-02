import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { makeHarness, type Harness } from "./harness.js";

describe("suspended identities", () => {
  const domain = "leaf.trial.viz";
  let h: Harness;

  beforeEach(async () => {
    h = makeHarness();
    const { public_key } = (await h.cliJson("keygen", "--name", domain)).body;
    h.registry.extraRoute = (method) => method === "GET"
      ? Response.json({ name: domain, public_key, identity_status: "suspended" }) : undefined;
  });
  afterEach(() => h.cleanup());

  it.each([["verify", domain], ["invite", "create", domain, "--execute"]])(
    "reports suspension before %s sends a signed request", async (...args) => {
      const result = await h.cliJson(...args);
      expect(result.code).toBe(1);
      expect(result.body).toMatchObject({ error: { code: "E_IDENTITY_SUSPENDED" } });
      expect(h.registry.requests.map((request) => request.method)).toEqual(["GET"]);
    },
  );

  it("reports suspension instead of a match in both whoami formats", async () => {
    const result = await h.cliJson("whoami");
    expect(result.code).toBe(3);
    expect(result.body).toMatchObject({
      identities: [{ domain, registered: null, key_matches: null, error: { code: "E_IDENTITY_SUSPENDED" } }],
      skipped: [{ key_id: domain, code: "E_IDENTITY_SUSPENDED" }],
    });
    const human = await h.cli("whoami");
    expect(human.out).toContain("identity suspended");
    expect(human.out).not.toMatch(/key matches|KEY MISMATCH/);
  });

  it("checks the name before attributing suspension, even if the key is missing", async () => {
    for (const name of ["other.trial.viz", domain]) {
      h.registry.extraRoute = () => Response.json({ name, identity_status: "suspended" });
      const code = name === domain ? "E_IDENTITY_SUSPENDED" : "E_UNEXPECTED_RESPONSE";
      expect((await h.cliJson("verify", domain)).body).toMatchObject({ error: { code } });
    }
  });
});
