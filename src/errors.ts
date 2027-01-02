import path from "node:path";

export class CliError extends Error {
  /** Extra lines on what to do next; also `hints` in --json. */
  hints?: string[];

  constructor(
    readonly code: string,
    message: string,
    readonly exitCode = 1,
    readonly httpStatus?: number,
  ) {
    super(message);
  }

  withHints(hints: string[]): this {
    this.hints = hints;
    return this;
  }
}

const DISK_PROBLEMS: Record<string, string> = {
  ENOSPC: "the disk is full", EDQUOT: "your disk quota is used up", EROFS: "the disk is read-only",
};
const NOT_ALLOWED = new Set(["EACCES", "EPERM"]);
const CREATES = new Set(["open", "mkdir", "link", "rename"]);

/** Why a file could not be written, in words where the cause is a plain one. Only for an error from a write. */
export function writeProblem(e: unknown): string {
  const code = (e as NodeJS.ErrnoException | null)?.code;
  if (typeof code !== "string") return "error";
  const words = DISK_PROBLEMS[code] ?? (NOT_ALLOWED.has(code) ? "the folder is read-only for you" : undefined);
  return words ? `${words} (${code})` : code;
}

/** An error that no command explained, if it can only mean that the disk or the folder takes no files; else null. */
export function writeFailure(e: unknown): CliError | null {
  const { code, syscall, path: file } = (e ?? {}) as NodeJS.ErrnoException;
  if (typeof code !== "string" || !(code in DISK_PROBLEMS || (NOT_ALLOWED.has(code) && CREATES.has(syscall ?? "")))) return null;
  return new CliError("E_WRITE_FAILED", `cannot write ${file ? `in ${path.dirname(file)}` : "a file"}: ${writeProblem(e)}`);
}

export const usageError = (message: string) => new CliError("E_USAGE", message, 2);

export const INVITES_DISABLED = "invites are not enabled on this registry";
