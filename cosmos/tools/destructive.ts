/**
 * @module cosmos/tools/destructive
 * Acyclic destructive-admin tool module: single owner of the opt-in,
 * approval-gated `cosmos_delete_resource` tool.
 */

import {
  COSMOS_DESTRUCTIVE_RESOURCE_TYPES,
  deleteResourceMutationSpec,
  type CosmosDestructiveResourceType,
} from "../mutations/destructive.ts";
import {
  makeErrorResult,
  makeJsonResult,
  singleLineIdSchema,
  type CosmosSpaceFilterState,
  type CosmosToolsApiLike,
} from "../tools-shared.ts";
import type { CosmosOpsToolsDeps } from "./ops.ts";

export { COSMOS_DESTRUCTIVE_RESOURCE_TYPES, type CosmosDestructiveResourceType };

const DESTRUCTIVE_ADMIN_TOOL_NAME = "cosmos_delete_resource";

function buildDeleteResourceSchema<TSchema, TObject extends TSchema>(
  Type: CosmosToolsApiLike<TSchema, TObject>["typebox"]["Type"],
): TObject {
  const idField = (description: string) => singleLineIdSchema(Type, description);
  return Type.Object(
    {
      resourceType: Type.Union(
        COSMOS_DESTRUCTIVE_RESOURCE_TYPES.map((t) => Type.Literal(t)),
        {
          description:
            "Type of Cosmos resource to delete or archive (expert and resident soft-delete unless hardDelete: true for resident; other types are permanent/irreversible).",
        },
      ),
      id: idField("Target resource ID (POSIX path for vfs_file; comment ID for vfs_comment)."),
      spaceId: Type.Optional(idField("Optional Space ID scope for the target resource.")),
      filesystemId: Type.Optional(
        idField('VFS filesystem ID ("user", "org", or "space") for vfs_file / vfs_comment.'),
      ),
      fileId: Type.Optional(idField("Opaque VFS file ID for vfs_comment deletion.")),
      vfsPath: Type.Optional(idField("POSIX relative VFS path for vfs_comment deletion.")),
      baseSeq: Type.Optional(
        Type.Number({
          minimum: 1,
          description: "Optional explicit baseSeq (> 0) for vfs_file deletion.",
        }),
      ),
      hardDelete: Type.Optional(
        Type.Boolean({ description: "Permanent non-restorable deletion (resident only)." }),
      ),
    },
    { additionalProperties: false },
  );
}

/**
 * Registers `cosmos_delete_resource` (opt-in via `enableDestructiveAdminTools`,
 * requiring interactive TUI one-shot approval). Experts and non-hard-delete
 * Residents soft-delete; all other resource types are permanent/irreversible.
 */
export function registerCosmosDestructiveTools<
  TSchema = unknown,
  TObject extends TSchema = TSchema,
>(
  pi: CosmosToolsApiLike<TSchema, TObject>,
  deps: Pick<CosmosOpsToolsDeps<TSchema, TObject>, "registerMutatingTool"> & CosmosSpaceFilterState,
): void {
  const { Type } = pi.typebox;
  deps.registerMutatingTool({
    name: DESTRUCTIVE_ADMIN_TOOL_NAME,
    label: "Cosmos: Delete Resource",
    description:
      "Delete or archive a Cosmos resource (opt-in; requires enableDestructiveAdminTools and interactive TUI one-shot approval). Experts and residents (without hardDelete: true) perform restorable soft-delete; resident with hardDelete: true and other resource types are permanent/irreversible. Supports: vfs_file, vfs_comment, integration_disconnect, expert, resident, event_source, workflow, webhook, space, project, group, base_image, pool, network_archive.",
    parameters: buildDeleteResourceSchema(Type),
    spec: deleteResourceMutationSpec,
    parseInput: ({ params }) => ({ params, spaceFilterState: deps }),
    presentResult: ({ result }) => {
      if (result.errorMessage !== undefined) {
        const errRes = makeErrorResult(result.errorMessage);
        return result.includeErrorDetails ? { ...errRes, details: result.payload } : errRes;
      }
      return makeJsonResult(result.payload);
    },
  });
}
