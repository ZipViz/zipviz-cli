// ELU-1249: the OS password store sign-up route (ELU-1259) for the command
// line. Windows, and Linux with a keyring, when no ZipViz signer is installed.
// Switched off unless ZIPVIZ_OS_STORE_ROUTE=1, on top of the signer route's
// own switch. The rules, the stop codes and the messages are the same as
// zipviz-mcp's (shared vectors: test-vectors/os-store-route-v1.json).
//
// Order of choice: a signer if one is installed, otherwise this route,
// otherwise stop with a plain message. Never a key file.
//
// No import, migrate or export, by decision (Zorro, ELU-1259, 09/12/2026). The
// key is always made in place: generated in this process and handed straight
// to the store on its standard input. Never written to a file, printed, or put
// in an argument or environment variable.
import { generateKeyPairSync } from "node:crypto";
import { checkStart, makeStart, type ReportedFields, type StartFields } from "./codec.js";
import { OsStore, publicHexOf } from "./os-store-driver.js";

export {
  OsStore, OsStoreError, probeOsStore, OS_STORE_SERVICE, OS_STORE_PLATFORMS, LINUX_SECRET_TOOL, defaultToolRunner,
} from "./os-store-driver.js";
export type { OsStoreErrorCode, StoreCall, ToolResult, ToolRunner } from "./os-store-driver.js";

/** The store route is offered only when this is exactly "1". Off by default. */
export const OS_STORE_ROUTE_FLAG = "ZIPVIZ_OS_STORE_ROUTE";

/**
 * The warning shown to the owner once, before the key is made.
 * [COPY NEEDED]: Stu's words, pending on ELU-1259. Do not switch the route on
 * for owners until this placeholder is replaced with the approved text.
 */
export const OS_STORE_WARNING = "[COPY NEEDED]";

/** Draft wording, the same as zipviz-mcp's route note; Stu may change it. */
export const OS_STORE_ROUTE_NOTE =
  "This is the weaker route: the key is kept in this computer's password store, and any program you run can read it. " +
  "The stronger routes are the ZipViz Mac app and the ZipViz server signer.";

export type RouteStopCode = "E_ROUTE_OFF" | "E_ROUTE_MAC_APP" | "E_ROUTE_PLATFORM" | "E_ROUTE_NO_KEYRING" | "E_ROUTE_NO_STORE";

/** Plain messages for each stop, the same as zipviz-mcp's. Draft wording; Stu may change it. */
export const ROUTE_MESSAGES: Readonly<Record<RouteStopCode, string>> = Object.freeze({
  E_ROUTE_OFF: "No ZipViz signer is installed, and signing up with the OS password store is switched off. Nothing was saved.",
  E_ROUTE_MAC_APP: "On a Mac, sign up with the ZipViz Mac app. Nothing was saved.",
  E_ROUTE_PLATFORM: "This operating system has no ZipViz sign-up route yet. Nothing was saved.",
  E_ROUTE_NO_KEYRING: "This Linux machine has no keyring running, so it has no sign-up route without admin rights. Ask an admin to install the ZipViz server signer. Nothing was saved.",
  E_ROUTE_NO_STORE: "Windows Credential Manager could not be reached on this machine, so it has no sign-up route. Nothing was saved.",
});

export type RouteInput = { platform: string; signerInstalled: boolean; storeAvailable: boolean; enabled: boolean };
export type RouteChoice =
  | Readonly<{ route: "signer" }>
  | Readonly<{ route: "os-store"; warning: string }>
  | Readonly<{ route: "none"; code: RouteStopCode; message: string }>;

type Env = Readonly<Record<string, string | undefined>>;

export function osStoreRouteEnabled(env: Env): boolean {
  return env[OS_STORE_ROUTE_FLAG] === "1";
}

const stop = (code: RouteStopCode): RouteChoice => Object.freeze({ route: "none", code, message: ROUTE_MESSAGES[code] });

/** Picks the sign-up route. Pure: the caller supplies what it found. Same logic as zipviz-mcp. */
export function chooseSignUpRoute(input: RouteInput): RouteChoice {
  if (input.signerInstalled) return Object.freeze({ route: "signer" });
  if (!input.enabled) return stop("E_ROUTE_OFF");
  if (input.platform === "darwin") return stop("E_ROUTE_MAC_APP");
  if (input.platform !== "linux" && input.platform !== "win32") return stop("E_ROUTE_PLATFORM");
  if (!input.storeAvailable) return stop(input.platform === "linux" ? "E_ROUTE_NO_KEYRING" : "E_ROUTE_NO_STORE");
  return Object.freeze({ route: "os-store", warning: OS_STORE_WARNING });
}

/**
 * Steps 2 and 3 of the one sign-up contract on the store route: validate,
 * show the warning, make the key straight into the store, and sign the
 * request with the key read back. Bad input shows nothing and never touches
 * the store. Returns the signed bytes and a re-signer for a stale clock.
 */
export async function osStoreSignUp(opts: {
  store: OsStore; show: (text: string) => void; fields: StartFields; reported: ReportedFields;
  signupId: string; now: () => number; audience: string;
}): Promise<{ publicKey: string; bytes: string; resign: () => string }> {
  checkStart(opts.fields, opts.signupId, opts.now(), opts.audience, opts.reported);
  opts.show(OS_STORE_WARNING);
  const { privateKey } = generateKeyPairSync("ed25519");
  opts.store.createSync(opts.signupId, privateKey);
  const stored = opts.store.loadPrivateKeySync(opts.signupId);
  const bytes = makeStart(opts.fields, opts.signupId, stored, opts.now(), opts.audience, opts.reported);
  // A re-sign (stale clock) reads the key back from the store again; nothing keeps it.
  const resign = () => makeStart(opts.fields, opts.signupId, opts.store.loadPrivateKeySync(opts.signupId), opts.now(),
    opts.audience, opts.reported);
  return { publicKey: publicHexOf(stored), bytes, resign };
}
