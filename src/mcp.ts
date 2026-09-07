// Bridge — the MCP server (stdio transport).
//
// Exposes list/get/search/create/update tools for people, companies, tasks,
// events (+ get_digest). Reads decrypt locally; writes encrypt locally. The
// Nest server only ever sees ciphertext + the API key.
//
// Scopes: the bridge respects the key's scopes by simply forwarding requests —
// the Nest REST API enforces scope per-route (a read-only key gets 403 on a
// write, surfaced back to Claude as an error). We also pre-gate write tools
// when the key is known to be read-only, for a cleaner message.

import { z } from "zod";

import { DataLayer } from "./data";
import { findPossibleDuplicates, normalizeText } from "./dedup";
import { NestApiError } from "./nestClient";
import type { CrmModel } from "./crypto";

// The MCP SDK is ESM-only; this file compiles to CommonJS, so we load the SDK
// via dynamic import() at runtime (a CJS require() of an ESM-only package
// throws). McpServer is typed loosely to keep the surface simple.
// eslint-disable-next-line @typescript-eslint/no-explicit-any
type McpServer = any;

// Server-level instructions: handed to the client at the initialize handshake,
// so ANY connected AI inherits "Nest is the source of truth" with no per-agent
// memory file. Kept tight and imperative; no em-dashes.
const NEST_INSTRUCTIONS =
  "Nest is the source of truth for this user's work, not your conversation memory. " +
  "On any question about what to do next, what to work on, planning the day or week, " +
  "or what is on their plate, call get_digest FIRST and answer from it. " +
  "Keep task state live: set update_task status to in_progress when you start a task " +
  "and done when it is finished. " +
  "Log new to-dos with create_task, which soft-blocks duplicates, so search or update " +
  "an existing task first; never keep a separate task list in your own memory. " +
  "The whole plate, tasks plus people follow-ups, is anchored in Nest; treat it as " +
  "canonical and keep it current. Use the normal create/update tools for authorized work. " +
  "Use propose_changes only when the user asks for a preview or a reviewable batch. Never claim a proposal is applied.";

async function loadSdk(): Promise<{
  McpServer: new (
    info: { name: string; version: string },
    options?: { instructions?: string }
  ) => McpServer;
  StdioServerTransport: new () => unknown;
}> {
  const mcp = await import("@modelcontextprotocol/sdk/server/mcp.js");
  const stdio = await import("@modelcontextprotocol/sdk/server/stdio.js");
  return {
    McpServer: mcp.McpServer,
    StdioServerTransport: stdio.StdioServerTransport,
  };
}

// The server's view of unlock status. Because the unlock now runs in the
// BACKGROUND (so the MCP handshake returns instantly), none of these fields are
// known at buildServer() time — they are read LAZILY at tool-call time via
// getStatus(), after the in-flight unlock has settled.
export interface BridgeStatus {
  canWrite: boolean; // the key has crm:write / tasks:write
  encrypted: boolean;
  unlocked: boolean; // a DEK is held (encrypted accounts only)
}

export interface BridgeContext {
  data: DataLayer;
  // Block until the background unlock finishes; throws a clean Error if it
  // failed (wrong password / invalid key / endpoint error). Write tools call
  // this (via DataLayer) before checking canWrite, so scopes are known.
  ensureUnlocked: () => Promise<void>;
  // Current unlock status, read lazily (post-unlock) for the write gate.
  getStatus: () => BridgeStatus;
}

function jsonResult(value: unknown) {
  return {
    content: [
      { type: "text" as const, text: JSON.stringify(value, null, 2) },
    ],
  };
}

function errResult(e: unknown) {
  const msg =
    e instanceof NestApiError
      ? `Nest API error (${e.status}): ${e.message}`
      : e instanceof Error
        ? e.message
        : String(e);
  return {
    isError: true as const,
    content: [{ type: "text" as const, text: msg }],
  };
}

// Simple client-side fuzzy filter for search tools (the REST API has no text
// search on encrypted content — we decrypt locally then match). Two passes:
// plain substring on any field, then an all-words fallback (every query token
// present SOMEWHERE across the searched fields, any order) so multi-word
// queries like "ambassador applications" still hit
// "Review ambassador applications, decide accept / trial / pass".
function matches(row: Record<string, unknown>, q: string, keys: string[]): boolean {
  const needle = q.toLowerCase().trim();
  if (!needle) return false;
  const hay = keys
    .map((k) => (typeof row[k] === "string" ? (row[k] as string) : ""))
    .join(" ")
    .toLowerCase();
  if (hay.includes(needle)) return true;
  const hayNorm = normalizeText(hay);
  const tokens = normalizeText(needle).split(" ").filter(Boolean);
  return tokens.length > 0 && tokens.every((t) => hayNorm.includes(t));
}

// ---- duplicate guard on create_* --------------------------------------------
// See src/dedup.ts for the why + the scoring. Each create_* tool declares
// which field carries the record's identity ("title"/"name") and which
// existing records count as live candidates; the guard soft-blocks a likely
// duplicate with a structured result unless the caller passes
// allowDuplicate: true.
const DEDUP_SCAN_CAP = 500;

interface DedupSpec {
  field: "title" | "name";
  noun: string; // "task", "person", ...
  searchTool: string;
  updateTool: string;
  // Which existing records to compare against (e.g. only OPEN tasks).
  isCandidate?: (row: Record<string, unknown>) => boolean;
}

const openTask = (row: Record<string, unknown>): boolean => {
  const s = typeof row.status === "string" ? row.status : "";
  return s !== "done" && s !== "archived" && row.archived !== true;
};

export async function buildServer(ctx: BridgeContext): Promise<McpServer> {
  const { McpServer } = await loadSdk();
  const server: McpServer = new McpServer(
    {
      name: "nest-bridge",
      version: "1.2.1",
    },
    { instructions: NEST_INSTRUCTIONS }
  );

  // Descriptions are registered ONCE at startup, before the background unlock
  // finishes — so this note can't depend on the (not-yet-known) unlock state.
  // Tool calls themselves await the unlock; if it's an encrypted account the
  // bridge decrypts locally once unlocked. Keep the note generic + honest.
  const encNote =
    " If your Nest account is end-to-end encrypted, the bridge unlocks with your" +
    " password in the background and decrypts/encrypts locally so you see and" +
    " write real content; the server only ever sees ciphertext.";

  // Shared write-gate: tool calls go through DataLayer (which awaits the unlock)
  // for the heavy lifting, but the canWrite scope is only known post-unlock, so
  // write tools ensure the unlock settled, then check the scope for a clean
  // "read-only" message before attempting the write.
  async function ensureWritable(): Promise<void> {
    await ctx.ensureUnlocked();
    if (!ctx.getStatus().canWrite) {
      throw new Error("This API key is read-only (no write scope).");
    }
  }

  server.registerTool('propose_changes', {
    description: 'Prepare a private, encrypted preview of 1–20 people/task creates or updates. Does not modify records. The user reviews and applies the batch in Nest, with undo available if records have no newer edits. Requires an encrypted account and full people/task read/write scopes.',
    inputSchema: {changes:z.array(z.object({model:z.enum(['person','task']),kind:z.enum(['create','update']),id:z.string().optional(),data:z.record(z.string(),z.unknown())})).min(1).max(20)},
  }, async (args: {changes: Parameters<DataLayer['proposeChanges']>[0]}) => {
    try { await ensureWritable(); return jsonResult(await ctx.data.proposeChanges(args.changes)); }
    catch (e) { return errResult(e); }
  });

  // ---- generic registrars -------------------------------------------------

  const listFilter = {
    status: z.string().optional().describe("Filter by status"),
    dueWithin: z
      .enum(["today", "week", "overdue"])
      .optional()
      .describe("Filter by next-action / due date window"),
    limit: z.number().int().min(1).max(1000).optional(),
  };

  function registerList(
    name: string,
    model: CrmModel,
    desc: string,
    extra: Record<string, z.ZodTypeAny> = {}
  ) {
    server.registerTool(
      name,
      {
        description: desc + encNote,
        inputSchema: { ...listFilter, ...extra },
      },
      async (args: Record<string, unknown>) => {
        try {
          const rows = await ctx.data.list(model, args as never);
          return jsonResult({ count: rows.length, items: rows });
        } catch (e) {
          return errResult(e);
        }
      }
    );
  }

  function registerGet(name: string, model: CrmModel, desc: string) {
    server.registerTool(
      name,
      {
        description: desc + encNote,
        inputSchema: { id: z.string().describe("The record's _id") },
      },
      async (args: { id: string }) => {
        try {
          const row = await ctx.data.get(model, args.id);
          if (!row) return errResult(new Error("not_found"));
          return jsonResult(row);
        } catch (e) {
          return errResult(e);
        }
      }
    );
  }

  function registerSearch(
    name: string,
    model: CrmModel,
    keys: string[],
    desc: string
  ) {
    server.registerTool(
      name,
      {
        description: desc + encNote,
        inputSchema: {
          query: z.string().describe("Text to fuzzy-match against content"),
          limit: z.number().int().min(1).max(1000).optional(),
        },
      },
      async (args: { query: string; limit?: number }) => {
        try {
          const rows = await ctx.data.list(model, { limit: 1000 });
          const hits = rows
            .filter((r) => matches(r, args.query, keys))
            .slice(0, args.limit ?? 50);
          return jsonResult({ count: hits.length, items: hits });
        } catch (e) {
          return errResult(e);
        }
      }
    );
  }

  function registerCreate(
    name: string,
    model: CrmModel,
    shape: Record<string, z.ZodTypeAny>,
    desc: string,
    dedup?: DedupSpec
  ) {
    // Every create tool leads with the search-first rule so an agent reading
    // only this description still does the right thing.
    const lead = dedup
      ? `SEARCH FIRST (${dedup.searchTool}) — prefer updating an existing ${dedup.noun} (${dedup.updateTool}) over creating a near-duplicate. This tool soft-blocks likely duplicates (returns reason "possible_duplicate" with the matches instead of creating) unless allowDuplicate: true. `
      : "";
    const inputSchema: Record<string, z.ZodTypeAny> = dedup
      ? {
          ...shape,
          allowDuplicate: z
            .boolean()
            .optional()
            .describe(
              "Bypass the duplicate guard. Pass true ONLY after a blocked attempt, once you've reviewed possibleDuplicates and confirmed this record is genuinely new (default false)."
            ),
        }
      : shape;
    server.registerTool(
      name,
      { description: lead + desc + encNote, inputSchema },
      async (args: Record<string, unknown>) => {
        try {
          await ensureWritable();
          const { allowDuplicate, ...fields } = args;
          const clean = Object.fromEntries(
            Object.entries(fields).filter(([, v]) => v !== undefined)
          );
          if (dedup && allowDuplicate !== true) {
            const incoming = clean[dedup.field];
            if (typeof incoming === "string" && incoming.trim()) {
              let candidates: Record<string, unknown>[] = [];
              try {
                candidates = await ctx.data.list(model, {
                  limit: DEDUP_SCAN_CAP,
                });
              } catch {
                // Fail OPEN: a broken read must never block a create.
              }
              if (dedup.isCandidate) {
                candidates = candidates.filter(dedup.isCandidate);
              }
              const dups = findPossibleDuplicates(
                incoming,
                candidates,
                dedup.field
              );
              if (dups.length > 0) {
                return jsonResult({
                  created: false,
                  reason: "possible_duplicate",
                  possibleDuplicates: dups,
                  hint: `A similar ${dedup.noun} already exists — do NOT create a duplicate. Prefer ${dedup.updateTool} on the closest match above (inspect with ${dedup.searchTool} if unsure). Only if this is genuinely NEW, retry with allowDuplicate: true.`,
                });
              }
            }
          }
          const created = await ctx.data.create(model, clean);
          return jsonResult({ created: true, record: created });
        } catch (e) {
          return errResult(e);
        }
      }
    );
  }

  function registerUpdate(
    name: string,
    model: CrmModel,
    shape: Record<string, z.ZodTypeAny>,
    desc: string
  ) {
    server.registerTool(
      name,
      {
        description: desc + encNote,
        inputSchema: { id: z.string().describe("The record's _id"), ...shape },
      },
      async (args: Record<string, unknown>) => {
        try {
          await ensureWritable();
          const { id, ...rest } = args as { id: string } & Record<string, unknown>;
          const changes = Object.fromEntries(
            Object.entries(rest).filter(([, v]) => v !== undefined)
          );
          const updated = await ctx.data.update(model, id, changes);
          return jsonResult(updated);
        } catch (e) {
          return errResult(e);
        }
      }
    );
  }

  // ---- PEOPLE -------------------------------------------------------------
  registerList(
    "list_people",
    "person",
    "List people in your CRM. Filter by status or dueWithin."
  );
  registerGet("get_person", "person", "Get one person by id, with notes.");
  registerSearch(
    "search_people",
    "person",
    ["name", "companyName", "role", "notes", "channelMet"],
    "Search people by name/company/role/notes."
  );
  registerCreate(
    "create_person",
    "person",
    {
      name: z.string().describe("Full name"),
      companyName: z.string().optional(),
      role: z.string().optional(),
      channelMet: z.string().optional(),
      status: z.string().optional().describe("cold|contacted|replied|met|in_conversation|close|customer|dead|parked"),
      nextAction: z.string().optional(),
      nextActionDate: z.string().optional().describe("ISO date"),
      linkedin: z.string().optional(),
      twitter: z.string().optional(),
      telegram: z.string().optional(),
      email: z.string().optional().describe("Email address"),
      notes: z.string().optional(),
      tags: z.array(z.string()).optional(),
    },
    "Create a person.",
    {
      field: "name",
      noun: "person",
      searchTool: "search_people",
      updateTool: "update_person",
    }
  );
  registerUpdate(
    "update_person",
    "person",
    {
      name: z.string().optional(),
      companyName: z.string().optional(),
      role: z.string().optional(),
      channelMet: z.string().optional(),
      status: z.string().optional(),
      nextAction: z.string().optional(),
      nextActionDate: z.string().optional(),
      linkedin: z.string().optional(),
      twitter: z.string().optional(),
      telegram: z.string().optional(),
      email: z.string().optional().describe("Email address"),
      notes: z.string().optional(),
      tags: z.array(z.string()).optional(),
    },
    "Update a person (only the fields you pass change)."
  );

  // ---- COMPANIES ----------------------------------------------------------
  registerList("list_companies", "company", "List companies.");
  registerGet("get_company", "company", "Get one company by id, with notes.");
  registerSearch(
    "search_companies",
    "company",
    ["name", "notes"],
    "Search companies by name/notes."
  );
  registerCreate(
    "create_company",
    "company",
    {
      name: z.string().describe("Company name"),
      city: z.string().optional(),
      category: z.string().optional(),
      website: z.string().optional(),
      notes: z.string().optional(),
      tags: z.array(z.string()).optional(),
    },
    "Create a company.",
    {
      field: "name",
      noun: "company",
      searchTool: "search_companies",
      updateTool: "update_company",
    }
  );
  registerUpdate(
    "update_company",
    "company",
    {
      name: z.string().optional(),
      city: z.string().optional(),
      category: z.string().optional(),
      website: z.string().optional(),
      notes: z.string().optional(),
      tags: z.array(z.string()).optional(),
    },
    "Update a company."
  );

  // ---- TASKS --------------------------------------------------------------
  registerList(
    "list_tasks",
    "task",
    "List tasks. Filter by status or dueWithin. Use to review the board before suggesting priorities. Each task carries sortOrder - the user's manual board position within its status column (ascending)."
  );
  registerGet("get_task", "task", "Get one task by id, with notes.");
  registerSearch(
    "search_tasks",
    "task",
    ["title", "notes"],
    "Search tasks by title/notes."
  );
  registerCreate(
    "create_task",
    "task",
    {
      title: z.string().describe("Task title"),
      dueDate: z.string().optional().describe("ISO date"),
      status: z.string().optional().describe("backlog|todo|in_progress|done"),
      priority: z.string().optional().describe("high|medium|low"),
      // Plaintext metadata (like status/dueDate) — passes through untouched.
      // Older Nest servers without the feature just strip it (zod), so this
      // degrades silently: the task is created as a normal one-off.
      recurrence: z
        .enum(["weekly", "biweekly", "monthly", ""])
        .optional()
        .describe(
          'Repeat cadence. Recurring tasks roll forward on completion instead of closing; set "" to stop repeating.'
        ),
      // Plaintext metadata like status/dueDate. The user drags cards into a
      // manual order on the Nest board; the server keeps that order. Old
      // servers without the feature strip it silently (zod).
      sortOrder: z
        .number()
        .optional()
        .describe(
          "Manual board position within the status column (ascending). Omit to append at the bottom."
        ),
      relatedPerson: z.string().optional().describe("Person _id"),
      relatedEvent: z.string().optional().describe("Event _id"),
      notes: z.string().optional(),
    },
    "Create a task. An existing open task often already covers the work — update that one instead. Tasks keep the user's manual board order; omit sortOrder to append at the bottom of the status column.",
    {
      field: "title",
      noun: "task",
      searchTool: "search_tasks / list_tasks",
      updateTool: "update_task",
      isCandidate: openTask, // only OPEN tasks count as duplicates
    }
  );
  registerUpdate(
    "update_task",
    "task",
    {
      title: z.string().optional(),
      dueDate: z.string().optional(),
      status: z.string().optional().describe("backlog|todo|in_progress|done"),
      priority: z.string().optional(),
      // See create_task: plaintext metadata, silently ignored by old servers.
      recurrence: z
        .enum(["weekly", "biweekly", "monthly", ""])
        .optional()
        .describe(
          'Repeat cadence. Recurring tasks roll forward on completion instead of closing; set "" to stop repeating.'
        ),
      // See create_task: plaintext metadata; the user's manual board order.
      sortOrder: z
        .number()
        .optional()
        .describe(
          "Manual board position within the status column (ascending). Leave unset to keep the user's placement."
        ),
      relatedPerson: z.string().optional(),
      relatedEvent: z.string().optional(),
      notes: z.string().optional(),
    },
    'Update a task. Keep state current as work happens: set status "in_progress" when the user starts a task and "done" when it\'s finished; adjust priority as things shift. Be conservative marking "done" (confirm if unsure). Marking a recurring task (recurrence set) "done" rolls it to its next occurrence instead of closing it; set recurrence "" to stop it repeating.'
  );
  // Recurring tasks: the SERVER owns the roll-forward. Completing a task whose
  // `recurrence` is set does not close it — the server advances dueDate to the
  // next occurrence and resets status to "todo", and that updated record is
  // what this tool returns. To finish a recurring task for good: update_task
  // with recurrence "" first, then complete. On an old server (no recurrence
  // support) the field never exists, so complete_task just closes as before.
  server.registerTool(
    "complete_task",
    {
      description:
        'Mark a task done (metadata-only). A recurring task (recurrence set) is NOT closed: the server rolls its dueDate to the next occurrence and resets status to "todo" — check the returned record and report "done, next occurrence {dueDate}" instead of "closed". To finish a recurring task for good, update_task with recurrence "" first.',
      inputSchema: { id: z.string().describe("The task _id") },
    },
    async (args: { id: string }) => {
      try {
        await ensureWritable();
        return jsonResult(await ctx.data.completeTask(args.id));
      } catch (e) {
        return errResult(e);
      }
    }
  );

  // ---- EVENTS -------------------------------------------------------------
  registerList("list_events", "event", "List events. Filter by status.");
  registerGet("get_event", "event", "Get one event by id, with notes.");
  registerSearch(
    "search_events",
    "event",
    ["title", "notes", "researchNotes"],
    "Search events by title/notes."
  );
  registerCreate(
    "create_event",
    "event",
    {
      title: z.string().describe("Event title (kept as cleartext metadata)"),
      date: z.string().describe("ISO date"),
      city: z.string().optional(),
      venue: z.string().optional(),
      type: z.string().optional(),
      status: z.string().optional(),
      url: z.string().optional(),
      notes: z.string().optional(),
      researchNotes: z.string().optional(),
      tags: z.array(z.string()).optional(),
    },
    "Create an event.",
    {
      field: "title",
      noun: "event",
      searchTool: "search_events",
      updateTool: "update_event",
    }
  );
  registerUpdate(
    "update_event",
    "event",
    {
      title: z.string().optional(),
      date: z.string().optional(),
      city: z.string().optional(),
      venue: z.string().optional(),
      type: z.string().optional(),
      status: z.string().optional(),
      url: z.string().optional(),
      notes: z.string().optional(),
      researchNotes: z.string().optional(),
      tags: z.array(z.string()).optional(),
    },
    "Update an event."
  );

  // ---- MERCHANTS ----------------------------------------------------------
  // Shared field shape (loose strings/enums, mirroring the person/company tools)
  // matching lib/crmValidation MerchantCreate/PatchSchema. notes + the contact/
  // owner free-text fields are encrypted; the rest is cleartext metadata.
  const merchantBase: Record<string, z.ZodTypeAny> = {
    zone: z.string().optional(),
    address: z.string().optional(),
    type: z
      .string()
      .optional()
      .describe("fnb_cafe|fnb_restaurant|fnb_bar|retail|hotel|coworking|wellness|other"),
    paymentRails: z.array(z.string()).optional(),
    foreignCustomerMix: z.string().optional().describe("low|medium|high|unknown"),
    visitStatus: z
      .string()
      .optional()
      .describe("not_visited|visited_cold|visited_pitched|signage_placed|activated|declined"),
    lastVisit: z.string().optional().describe("ISO date"),
    preloadedCardGiven: z.boolean().optional(),
    preloadedCardAmount: z.number().optional(),
    contactPerson: z.string().optional(),
    contactInfo: z.string().optional(),
    ambassador: z.string().optional().describe("Person _id"),
    notes: z.string().optional(),
    tags: z.array(z.string()).optional(),
    source: z.string().optional(),
    qrInterested: z.string().optional().describe("not_offered|yes|maybe|no"),
    qrDeliveryStatus: z.string().optional().describe("not_offered|pending|shipped|delivered"),
    qrShippingContact: z.string().optional(),
    voiceMemoUrl: z.string().optional(),
    voiceMemoPath: z.string().optional(),
    intakeSubmittedAt: z.string().optional().describe("ISO date"),
    foreignPaymentIssues: z.string().optional().describe("unknown|yes|sometimes|no"),
    ownerName: z.string().optional(),
    paymentRanking: z
      .array(z.object({ rail: z.string(), rank: z.number().int() }))
      .optional(),
    promptpayReasons: z.array(z.string()).optional(),
    promptpayReasonOther: z.string().optional(),
    usdBalanceInterest: z.string().optional(),
    dailyVolume: z.string().optional(),
    foreignCustomerRegions: z.array(z.string()).optional(),
    cryptoFamiliarity: z.string().optional(),
    customerCryptoAskFrequency: z.string().optional(),
    bestContactTime: z.array(z.string()).optional(),
    yearsInBusiness: z.string().optional(),
    topPaymentMethod: z.string().optional(),
    ownerOrigin: z.string().optional(),
    foreignPaymentIssueTypes: z.array(z.string()).optional(),
    customerForeignPayAsk: z.string().optional(),
    crossBorderPayOut: z.string().optional(),
  };
  registerList(
    "list_merchants",
    "merchant",
    "List merchants (cafe/shop field visits). Filter by status."
  );
  registerGet("get_merchant", "merchant", "Get one merchant by id, with notes.");
  registerSearch(
    "search_merchants",
    "merchant",
    ["name", "city", "notes"],
    "Search merchants by name/city/notes."
  );
  registerCreate(
    "create_merchant",
    "merchant",
    {
      name: z.string().describe("Shop name"),
      city: z.string().describe("City"),
      ...merchantBase,
    },
    "Create a merchant.",
    {
      field: "name",
      noun: "merchant",
      searchTool: "search_merchants",
      updateTool: "update_merchant",
    }
  );
  registerUpdate(
    "update_merchant",
    "merchant",
    {
      name: z.string().optional(),
      city: z.string().optional(),
      ...merchantBase,
    },
    "Update a merchant (only the fields you pass change)."
  );

  // ---- ROUTES -------------------------------------------------------------
  // Ordered walking/meeting routes. No encrypted fields today (stop notes live
  // per-stop in cleartext); mirror lib/crmValidation RouteCreate/PatchSchema.
  const routeStop = z.object({
    merchantId: z.string().optional().describe("Merchant _id"),
    name: z.string().optional(),
    address: z.string().optional(),
    googleMapsUrl: z.string().optional(),
    order: z.number().int(),
    walkingMinFromPrev: z.number().optional(),
    notes: z.string().optional(),
    visited: z.boolean().optional(),
    visitedAt: z.string().optional().describe("ISO date"),
  });
  const routeBase: Record<string, z.ZodTypeAny> = {
    zone: z.string().optional(),
    session: z.string().optional(),
    date: z.string().optional().describe("ISO date"),
    ownerPersonId: z.string().optional().describe("Person _id"),
    status: z.string().optional().describe("planned|in_progress|complete"),
    stops: z.array(routeStop).optional(),
    isPublic: z.boolean().optional(),
    tags: z.array(z.string()).optional(),
    source: z.string().optional(),
  };
  registerList("list_routes", "route", "List routes. Filter by status.");
  registerGet("get_route", "route", "Get one route by id, with its stops.");
  registerSearch(
    "search_routes",
    "route",
    ["name", "city"],
    "Search routes by name/city."
  );
  registerCreate(
    "create_route",
    "route",
    {
      name: z.string().describe("Route name"),
      city: z.string().describe("City"),
      ...routeBase,
    },
    "Create a route.",
    {
      field: "name",
      noun: "route",
      searchTool: "search_routes",
      updateTool: "update_route",
    }
  );
  registerUpdate(
    "update_route",
    "route",
    {
      name: z.string().optional(),
      city: z.string().optional(),
      ...routeBase,
    },
    "Update a route (only the fields you pass change)."
  );

  // ---- SURVEYS (read-only) ------------------------------------------------
  // Public research surveys (nomad travelers + company founders). READ-ONLY:
  // submissions arrive via the public web forms, not the AI. These collections
  // are stored CLEARTEXT server-side (operator-only GET), so the bridge serves
  // them as a straight pass-through — no decrypt, no encrypted-vs-clear split.
  function registerSurveyList(
    name: string,
    coll: "nomad" | "founder",
    desc: string
  ) {
    server.registerTool(
      name,
      {
        description: desc,
        inputSchema: { limit: z.number().int().min(1).max(1000).optional() },
      },
      async (args: { limit?: number }) => {
        try {
          const rows = await ctx.data.listReadonly(coll, args);
          return jsonResult({ count: rows.length, items: rows });
        } catch (e) {
          return errResult(e);
        }
      }
    );
  }
  function registerSurveyGet(
    name: string,
    coll: "nomad" | "founder",
    desc: string
  ) {
    server.registerTool(
      name,
      { description: desc, inputSchema: { id: z.string().describe("The record's _id") } },
      async (args: { id: string }) => {
        try {
          const row = await ctx.data.getReadonly(coll, args.id);
          if (!row) return errResult(new Error("not_found"));
          return jsonResult(row);
        } catch (e) {
          return errResult(e);
        }
      }
    );
  }
  registerSurveyList(
    "list_nomad_responses",
    "nomad",
    "List nomad/traveler payment-research survey responses (newest first), with contact + free-text answer."
  );
  registerSurveyGet(
    "get_nomad_response",
    "nomad",
    "Get one nomad survey response by id, with contact + free-text answer."
  );
  registerSurveyList(
    "list_founder_leads",
    "founder",
    "List founder/company payroll-research survey leads (newest first), with contact + free-text answer."
  );
  registerSurveyGet(
    "get_founder_lead",
    "founder",
    "Get one founder survey lead by id, with contact + free-text answer."
  );

  // ---- DIGEST -------------------------------------------------------------
  server.registerTool(
    "get_digest",
    {
      description:
        "Get the actionable digest: overdue + due-today + upcoming tasks and people follow-ups, with counts. CALL THIS whenever the user asks what's next, what to work on, or to plan their day/week — the task board is the source of truth; answer from it, not from conversation memory." +
        encNote,
      inputSchema: {},
    },
    async () => {
      try {
        return jsonResult(await ctx.data.digest());
      } catch (e) {
        return errResult(e);
      }
    }
  );

  return server;
}

export async function runStdio(server: McpServer): Promise<void> {
  const { StdioServerTransport } = await loadSdk();
  const transport = new StdioServerTransport();
  await server.connect(transport);
}
