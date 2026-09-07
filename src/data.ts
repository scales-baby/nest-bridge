// Bridge — the CRM data layer: encrypt-on-write / decrypt-on-read.
//
// READ:  fetch ciphertext from the Nest REST API → hydrateRecord() with the DEK
//        locally → return plaintext to the MCP caller (Claude).
// WRITE: take the caller's plaintext → buildWritePayload() encrypts the
//        sensitive fields into an `enc` blob + blanks plaintext locally → POST
//        the ciphertext to the Nest API (the server stamps ownerId, stores the
//        blob, never sees plaintext or the DEK).
//
// When the account is UNENCRYPTED (no DEK), everything is a pass-through — the
// server stores/returns plaintext exactly as the web app does.

import { randomUUID } from "node:crypto";
import { NestClient } from "./nestClient";
import {
  buildWritePayload,
  hydrateRecord,
  type CrmModel,
  type StoredRecord,
} from "./crypto";

// Map a CrmModel to its REST collection path.
const PATHS: Record<CrmModel, string> = {
  person: "/api/people",
  company: "/api/companies",
  task: "/api/tasks",
  event: "/api/events",
  merchant: "/api/merchants",
  route: "/api/routes",
};

// Read-only survey collections (Nomad / Founder research surveys). These are
// NOT CRM models: they carry no `enc` blob (the server stores them cleartext and
// gates GET operator-only), so the bridge serves them as a straight pass-through
// with no decrypt step, and exposes ONLY list/get. There is no per-id REST route
// for them, so getReadonly filters the list client-side by _id.
export type ReadonlyCollection = "nomad" | "founder";
const READONLY_PATHS: Record<ReadonlyCollection, string> = {
  nomad: "/api/nomad",
  founder: "/api/founder",
};

// Digest composition (see DataLayer.digest). The section keys mirror the
// server's DigestData shape (lib/digest.ts in the Nest app); rows are treated
// loosely — the bridge only overwrites the known-blanked fields by _id.
const DIGEST_SECTION_CAP = 15;
const DIGEST_PEOPLE_SECTIONS = [
  "overduePeople",
  "dueTodayPeople",
  "dueThisWeekPeople",
  "staleLeads",
] as const;
const DIGEST_TASK_SECTIONS = [
  "overdueTasks",
  "dueTodayTasks",
  "upcomingTasks",
  // Actionable tasks with no due date (todo/in_progress + high-priority backlog).
  // Server blanks titles on a thin digest like every other task bucket, so it
  // must be rehydrated + capped here too, else undated titles arrive blank.
  "undatedTasks",
] as const;
const DIGEST_ALL_SECTIONS = [
  ...DIGEST_PEOPLE_SECTIONS,
  ...DIGEST_TASK_SECTIONS,
  "merchantFollowups",
] as const;

interface DigestRow {
  _id: string;
  [k: string]: unknown;
}
interface DigestLike {
  thin?: boolean;
  note?: unknown;
  [k: string]: unknown;
}

export interface Vault {
  encrypted: boolean;
  dek: Uint8Array | null;
  dekVersion: number;
}

// A gate the DataLayer awaits before every operation. It resolves once the
// background unlock has finished (or determined no unlock is needed). If the
// unlock FAILED (wrong password / invalid key / endpoint error) it rejects
// with a clear, human-readable Error so the tool call surfaces a clean message.
// Until it settles, calls simply await it — so a tool invoked before unlock
// completes waits for the in-flight unlock, then proceeds.
export type UnlockGate = () => Promise<void>;

export class DataLayer {
  constructor(
    private client: NestClient,
    private vault: Vault,
    private ensureUnlocked: UnlockGate = async () => {}
  ) {}

  private path(model: CrmModel): string {
    return PATHS[model];
  }

  // --- READS ---------------------------------------------------------------

  async list(
    model: CrmModel,
    query: Record<string, string | number | undefined> = {}
  ): Promise<Record<string, unknown>[]> {
    await this.ensureUnlocked();
    const qs = Object.entries(query)
      .filter(([, v]) => v !== undefined && v !== "")
      .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`)
      .join("&");
    const path = qs ? `${this.path(model)}?${qs}` : this.path(model);
    const rows = (await this.client.get<Record<string, unknown>[]>(path)) ?? [];
    return Promise.all(rows.map((r) => this.decrypt(model, r)));
  }

  async get(
    model: CrmModel,
    id: string
  ): Promise<Record<string, unknown> | null> {
    await this.ensureUnlocked();
    const row = await this.client.get<Record<string, unknown> | null>(
      `${this.path(model)}/${id}`
    );
    if (!row) return null;
    return this.decrypt(model, row);
  }

  private async decrypt(
    model: CrmModel,
    row: Record<string, unknown>
  ): Promise<Record<string, unknown>> {
    // hydrateRecord is a no-op for plaintext docs (no `enc`) and for unencrypted
    // accounts (dek=null leaves blanks). With the DEK it merges decrypted
    // content back over the cleartext metadata.
    try {
      return (await hydrateRecord(
        model,
        this.vault.dek,
        row as StoredRecord
      )) as Record<string, unknown>;
    } catch {
      // A single corrupt blob shouldn't blank the whole call — return as-is.
      return row;
    }
  }

  // Stage encrypted proposals only. Applying/undoing requires the browser session.
  async proposeChanges(changes: {model: 'person'|'task'; kind: 'create'|'update'; id?: string; data: Record<string,unknown>}[]) {
    await this.ensureUnlocked();
    if (!this.vault.encrypted || !this.vault.dek) throw new Error('Enable Nest encryption before using private AI review.');
    if (!changes.length || changes.length > 20) throw new Error('Propose 1 to 20 changes.');
    const prepared = [];
    for (const change of changes) {
      let current: Record<string,unknown> = {};
      if (change.kind === 'update') {
        if (!/^[a-f\d]{24}$/i.test(change.id || '')) throw new Error('Updates need a record id.');
        const raw = await this.client.get<StoredRecord>(`${this.path(change.model)}/${change.id}`);
        if (!raw?.enc) throw new Error('Read an encrypted record before proposing an update.');
        // Strict decryption: a corrupt record must never be replaced with blanks.
        current = await hydrateRecord(change.model, this.vault.dek, raw);
      }
      const data = await buildWritePayload(change.model, this.vault, {...current,...change.data}, change.data);
      prepared.push({model:change.model,kind:change.kind,...(change.kind === 'update' ? {id:change.id,expectedUpdatedAt:current.updatedAt}:{}),data});
    }
    const batch = await this.client.post<{_id:string;status:string}>('/api/changes', {requestId:randomUUID(),changes:prepared});
    return {id:batch._id,status:batch.status,reviewUrl:'https://nest.scales.baby/changes/',message:'Proposal saved. Nothing has been applied. Review and apply in Nest.'};
  }

  // --- WRITES --------------------------------------------------------------

  // Create: `fields` is the caller's plaintext. We encrypt locally (if the
  // account is encrypted) and POST ciphertext. Returns the created record,
  // decrypted back for the caller.
  async create(
    model: CrmModel,
    fields: Record<string, unknown>
  ): Promise<Record<string, unknown> | null> {
    await this.ensureUnlocked();
    const payload = await buildWritePayload(
      model,
      {
        encrypted: this.vault.encrypted,
        dek: this.vault.dek,
        dekVersion: this.vault.dekVersion,
      },
      fields,
      fields
    );
    const created = await this.client.post<Record<string, unknown> | null>(
      this.path(model),
      payload
    );
    if (!created) return null;
    return this.decrypt(model, created);
  }

  // Update: PATCH. For an encrypted account, `enc` is ONE per-doc blob, so we
  // must re-encrypt the COMPLETE sensitive set. We fetch + decrypt the current
  // record, merge the caller's changes on top, then build the write from the
  // merged full record (sensitive) + the caller's changes (cleartext only).
  async update(
    model: CrmModel,
    id: string,
    changes: Record<string, unknown>
  ): Promise<Record<string, unknown> | null> {
    await this.ensureUnlocked();
    let payload: Record<string, unknown>;
    if (this.vault.encrypted && this.vault.dek) {
      const current = await this.get(model, id); // decrypted
      const merged = { ...(current ?? {}), ...changes };
      payload = await buildWritePayload(
        model,
        {
          encrypted: true,
          dek: this.vault.dek,
          dekVersion: this.vault.dekVersion,
        },
        merged,
        changes
      );
    } else {
      // Unencrypted: pass the caller's changes through.
      payload = await buildWritePayload(
        model,
        { encrypted: false, dek: null },
        changes,
        changes
      );
    }
    const updated = await this.client.patch<Record<string, unknown> | null>(
      `${this.path(model)}/${id}`,
      payload
    );
    if (!updated) return null;
    return this.decrypt(model, updated);
  }

  // Convenience: mark a task done (metadata-only write, never touches content).
  async completeTask(id: string): Promise<Record<string, unknown> | null> {
    await this.ensureUnlocked();
    const updated = await this.client.patch<Record<string, unknown> | null>(
      `${this.path("task")}/${id}`,
      { status: "done" }
    );
    if (!updated) return null;
    return this.decrypt("task", updated);
  }

  // --- DIGEST ----------------------------------------------------------------
  // For an ENCRYPTED account the server's /api/digest is THIN: the bucketing,
  // ordering, dates and counts are all correct (they run on cleartext metadata),
  // but every name/title/note is blanked — the server holds no key. The bridge
  // therefore rebuilds a RICH digest client-side: keep the server's buckets
  // (ids, order, counts) and fill the blanked fields from the decrypted
  // people/tasks/merchants lists it already hydrates. Unencrypted accounts get
  // the server payload as-is. Either way, sections are capped so a big board
  // doesn't flood the caller (counts always carry the full totals).

  async digest(): Promise<unknown> {
    await this.ensureUnlocked();
    const raw = await this.client.get<DigestLike | null>("/api/digest");
    if (!raw || typeof raw !== "object") return raw;
    let digest: DigestLike = raw;
    if (digest.thin === true && this.vault.dek) {
      digest = await this.rehydrateDigest(digest);
    }
    return this.capDigestSections(digest);
  }

  private sectionRows(digest: DigestLike, key: string): DigestRow[] {
    const v = digest[key];
    return Array.isArray(v) ? (v as DigestRow[]) : [];
  }

  // Fill the thin digest's blanked fields from locally-decrypted records,
  // matched by _id (which the thin payload keeps). One list fetch per model,
  // and only for models that actually appear in the digest.
  private async rehydrateDigest(digest: DigestLike): Promise<DigestLike> {
    const out: DigestLike = { ...digest };

    const peopleRows = DIGEST_PEOPLE_SECTIONS.flatMap((k) =>
      this.sectionRows(digest, k)
    );
    const taskRows = DIGEST_TASK_SECTIONS.flatMap((k) =>
      this.sectionRows(digest, k)
    );
    const merchantRows = this.sectionRows(digest, "merchantFollowups");
    // Task rows carry a related-person NAME, so tasks also need the people list.
    const wantPeople = peopleRows.length > 0 || taskRows.length > 0;

    const none: Record<string, unknown>[] = [];
    const [people, tasks, merchants] = await Promise.all([
      wantPeople ? this.list("person") : none,
      // archived=all: the digest doesn't exclude archived tasks, the default
      // task list does — fetch everything so every digest id resolves.
      taskRows.length ? this.list("task", { archived: "all" }) : none,
      merchantRows.length ? this.list("merchant") : none,
    ]);

    const byId = (rows: Record<string, unknown>[]) =>
      new Map(rows.map((r) => [String(r._id), r]));
    const personById = byId(people);
    const taskById = byId(tasks);
    const merchantById = byId(merchants);
    const str = (v: unknown) => (typeof v === "string" ? v : "");

    for (const key of DIGEST_PEOPLE_SECTIONS) {
      out[key] = this.sectionRows(digest, key).map((row) => {
        const full = personById.get(String(row._id));
        if (!full) return row;
        return {
          ...row,
          name: str(full.name) || row.name,
          company: str(full.companyName) || row.company,
          nextAction: str(full.nextAction) || row.nextAction,
        };
      });
    }

    for (const key of DIGEST_TASK_SECTIONS) {
      out[key] = this.sectionRows(digest, key).map((row) => {
        const full = taskById.get(String(row._id));
        if (!full) return row;
        // The digest's relatedPerson is a NAME; on the task doc it's an id (or
        // a populated stub whose name is blank). Resolve via decrypted people.
        const rel = full.relatedPerson as unknown;
        const relId =
          typeof rel === "string"
            ? rel
            : rel && typeof rel === "object"
              ? String((rel as Record<string, unknown>)._id ?? "")
              : "";
        const relName = relId ? str(personById.get(relId)?.name) : "";
        return {
          ...row,
          title: str(full.title) || row.title,
          notes: str(full.notes) || row.notes,
          relatedPerson: relName || row.relatedPerson,
        };
      });
    }

    out.merchantFollowups = merchantRows.map((row) => {
      const full = merchantById.get(String(row._id));
      if (!full) return row;
      return {
        ...row,
        name: str(full.name) || row.name,
        city: str(full.city) || row.city,
        qrShippingContact: str(full.qrShippingContact) || row.qrShippingContact,
      };
    });

    out.thin = false;
    out.note =
      "Names/titles decrypted locally by the bridge (the server returned a thin digest).";
    return out;
  }

  // Cap each list section so a large board doesn't flood the MCP caller.
  // counts.* always carry the full totals; a note says what was trimmed.
  private capDigestSections(digest: DigestLike): DigestLike {
    const out: DigestLike = { ...digest };
    const trimmed: string[] = [];
    for (const key of DIGEST_ALL_SECTIONS) {
      const rows = this.sectionRows(digest, key);
      if (rows.length > DIGEST_SECTION_CAP) {
        out[key] = rows.slice(0, DIGEST_SECTION_CAP);
        trimmed.push(`${key} +${rows.length - DIGEST_SECTION_CAP} more`);
      }
    }
    if (trimmed.length) {
      out.note = [
        typeof out.note === "string" ? out.note : "",
        `Lists capped at ${DIGEST_SECTION_CAP}/section (${trimmed.join(", ")}); counts carry the full totals.`,
      ]
        .filter(Boolean)
        .join(" ");
    }
    return out;
  }

  // --- READ-ONLY SURVEYS (cleartext pass-through) --------------------------

  // List a survey collection. No decrypt: these docs are always cleartext.
  async listReadonly(
    coll: ReadonlyCollection,
    query: Record<string, string | number | undefined> = {}
  ): Promise<Record<string, unknown>[]> {
    await this.ensureUnlocked();
    const qs = Object.entries(query)
      .filter(([, v]) => v !== undefined && v !== "")
      .map(([k, v]) => `${encodeURIComponent(k)}=${encodeURIComponent(String(v))}`)
      .join("&");
    const base = READONLY_PATHS[coll];
    const path = qs ? `${base}?${qs}` : base;
    return (await this.client.get<Record<string, unknown>[]>(path)) ?? [];
  }

  // Get one survey row by _id. There is no per-id REST route for surveys, so we
  // fetch the (operator-scoped) list and find the row locally.
  async getReadonly(
    coll: ReadonlyCollection,
    id: string
  ): Promise<Record<string, unknown> | null> {
    const rows = await this.listReadonly(coll);
    return rows.find((r) => String(r._id) === id) ?? null;
  }
}
