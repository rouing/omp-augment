/**
 * Leaf contract for the read-only `cosmos://` internal URL protocol: scheme, spec, directory-entry
 * shape, and typed POSIX errors. Holds type-only host imports so every `protocol*` module can depend
 * on it without cycles or a runtime `@oh-my-pi/*` import.
 *
 * @module
 */

import type {
  InternalUrl,
  ProtocolHandler,
  ResolveContext,
  SchemeSpec,
} from "@oh-my-pi/pi-coding-agent/internal-urls";

/** Scheme registered with OMP's internal URL router. */
export const COSMOS_PROTOCOL_SCHEME = "cosmos" as const;

/** Read-only scheme spec. `write` is deliberately omitted so OMP's router denies every write. */
export const COSMOS_PROTOCOL_SPEC: SchemeSpec = Object.freeze({
  backing: "remote",
  selectors: "lines",
  pathAuthority: true,
  immutable: true,
});

type HostEntry = Awaited<ReturnType<NonNullable<ProtocolHandler["readDirectory"]>>>[number];

/** Host file-type values this protocol emits; derived so a host enum rename fails typecheck. */
export type CosmosDirFileType = Extract<`${HostEntry["fileType"]}`, "file" | "dir">;

/** One child returned by `readDirectory()`. */
export interface CosmosDirEntry {
  name: string;
  fileType: CosmosDirFileType;
}

/** Host handler contract with `readDirectory` required and typed without the host's native enum. */
export type CosmosLocalProtocolHandler = Omit<ProtocolHandler, "readDirectory"> & {
  readDirectory(url: InternalUrl, context?: ResolveContext): Promise<CosmosDirEntry[]>;
};

/** POSIX codes that OMP's URL filesystem reads from `error.code`. */
export type CosmosProtocolErrorCode =
  "EACCES" | "EINVAL" | "ENOENT" | "ENOTDIR" | "ENOTSUP" | "EIO";

/** Protocol failure with an explicit POSIX code, so OMP never has to guess one from the message. */
export class CosmosProtocolError extends Error {
  readonly code: CosmosProtocolErrorCode;

  constructor(code: CosmosProtocolErrorCode, message: string) {
    super(message);
    this.name = "CosmosProtocolError";
    this.code = code;
  }
}
