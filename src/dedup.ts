// Bridge — client-side duplicate detection for the create_* tools.
//
// WHY CLIENT-SIDE: the Nest server only ever sees ciphertext, so it cannot
// compare titles/names. The bridge holds the DECRYPTED records in memory, so
// it can fuzzy-match a new record's title/name against existing OPEN records
// BEFORE creating, and soft-block likely duplicates. The caller overrides a
// block with `allowDuplicate: true` after reviewing the matches.
//
// TRIGGERING INCIDENT (2026-07): an agent called create_task("Ambassador
// swipe sprint") while the in_progress task "Review ambassador applications,
// decide accept / trial / pass" already covered the work. Plain token-Jaccard
// misses that pair (one shared word out of many), so the scorer combines:
//   1. exact normalized equality
//   2. whole-string containment (one title inside the other)
//   3. token Jaccard + token containment (fuzzy tokens: prefix-tolerant, so
//      "application"/"applications" match)
//   4. a distinctive-SUBJECT overlap rule: after dropping generic task verbs
//      and glue words, a strong shared subject token ("ambassador") on a
//      short title still flags as a POSSIBLE duplicate.
// The guard is deliberately a bit sensitive: a false block costs one retry
// with allowDuplicate:true, while a real duplicate pollutes the board.

export const DUPLICATE_THRESHOLD = 0.6;

// Glue words + generic task VERBS and work NOUNS that carry no subject
// identity. Tuned against the real board so that e.g. "Send consolidated
// product feedback" vs "Review user feedback" do NOT collide on the generic
// send/review/feedback, while "Ambassador swipe sprint" vs "Review ambassador
// applications" DO collide on the subject "ambassador".
const STOPWORDS = new Set([
  // glue
  "a", "an", "the", "and", "or", "of", "for", "to", "in", "on", "with", "at",
  "from", "by", "up", "into", "out", "over", "under", "after", "before",
  "via", "per", "vs", "re", "not", "no", "all", "any", "this", "that", "it",
  "its", "his", "her", "their", "our", "your", "then", "than", "when", "how",
  // generic task verbs
  "do", "does", "done", "get", "got", "make", "made", "set", "add", "new",
  "create", "update", "review", "check", "fix", "send", "sent", "give",
  "take", "bring", "follow", "followup", "finish", "complete", "start",
  "stop", "work", "plan", "prep", "prepare", "draft", "write", "call",
  "meet", "meeting", "schedule", "sync", "align", "wire", "build", "run",
  "open", "close", "order", "buy", "publish", "launch", "research",
  "revisit", "decide", "secure", "confirm", "finalize", "finalise",
  // generic work nouns / time words
  "task", "tasks", "todo", "item", "items", "thing", "things", "stuff",
  "list", "note", "notes", "doc", "docs", "document", "documents",
  "report", "reports", "feedback", "email", "emails", "mail", "program",
  "project", "misc", "asap", "week", "weekly", "daily", "monthly",
  "today", "tomorrow",
]);

// Lowercase, strip diacritics + punctuation, collapse whitespace.
export function normalizeText(s: string): string {
  return s
    .toLowerCase()
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/[^a-z0-9]+/g, " ")
    .trim();
}

// Unique normalized tokens.
export function tokenize(s: string): string[] {
  const norm = normalizeText(s);
  return norm ? Array.from(new Set(norm.split(" "))) : [];
}

// Fuzzy token equality: exact, or prefix-tolerant for words >= 5 chars so
// singular/plural and simple inflections match (application/applications).
function tokensMatch(a: string, b: string): boolean {
  if (a === b) return true;
  if (a.length >= 5 && b.length >= 5) {
    return a.startsWith(b) || b.startsWith(a);
  }
  return false;
}

// Strict word equality with simple plural tolerance ("application" ==
// "applications"). Used by the single-strong-subject rule, which must NOT be
// prefix-fuzzy ("refresh" vs "refreshed" are different subjects).
function singular(t: string): string {
  return t.length >= 4 && t.endsWith("s") && !t.endsWith("ss")
    ? t.slice(0, -1)
    : t;
}
function sameWord(a: string, b: string): boolean {
  return a === b || singular(a) === singular(b);
}

function countMatches(small: string[], large: string[]): number {
  let n = 0;
  for (const t of small) if (large.some((u) => tokensMatch(t, u))) n++;
  return n;
}

// Subject-bearing tokens: not a stopword, not a bare number, >= 3 chars.
function distinctiveTokens(tokens: string[]): string[] {
  return tokens.filter(
    (t) => t.length >= 3 && !/^\d+$/.test(t) && !STOPWORDS.has(t)
  );
}

// Similarity in [0, 1]. See header comment for the component rules.
export function similarity(rawA: string, rawB: string): number {
  const a = normalizeText(rawA);
  const b = normalizeText(rawB);
  if (!a || !b) return 0;
  if (a === b) return 1;

  let score = 0;

  // Whole-string containment: "ambassador applications" inside
  // "review ambassador applications decide accept trial pass".
  const [shorter, longer] = a.length <= b.length ? [a, b] : [b, a];
  if (longer.includes(shorter)) {
    const shortTokenCount = tokenize(shorter).length;
    if (shortTokenCount >= 2) score = Math.max(score, 0.9);
    else if (shorter.length >= 6) score = Math.max(score, 0.65);
  }

  const ta = tokenize(a);
  const tb = tokenize(b);
  const [small, large] = ta.length <= tb.length ? [ta, tb] : [tb, ta];
  const inter = countMatches(small, large);
  const union = ta.length + tb.length - inter;
  if (union > 0) score = Math.max(score, inter / union); // Jaccard
  if (small.length > 0) score = Math.max(score, 0.85 * (inter / small.length));

  // Distinctive-subject overlap.
  const da = distinctiveTokens(ta);
  const db = distinctiveTokens(tb);
  if (da.length > 0 && db.length > 0) {
    const [smallD, largeD] = da.length <= db.length ? [da, db] : [db, da];
    const shared = smallD.filter((t) => largeD.some((u) => tokensMatch(t, u)));
    if (shared.length / smallD.length > 0.5) {
      // MOST of the shorter title's subject words already exist. Strictly
      // greater than half: a 2-word title sharing ONE word ("John Tan" vs
      // "John Lim", "Ship PBW" vs "Ship packs") must not flag.
      score = Math.max(score, 0.65);
    } else if (
      smallD.length <= 4 &&
      smallD.some(
        (t) => t.length >= 7 && largeD.some((u) => sameWord(t, u))
      )
    ) {
      // A short title sharing one strong subject word ("ambassador") with an
      // existing record: flag as a POSSIBLE duplicate (exactly threshold).
      // Requires the SAME word (plural-tolerant), not a fuzzy prefix.
      score = Math.max(score, DUPLICATE_THRESHOLD);
    }
  }

  return score;
}

export interface DuplicateHit {
  id: string;
  title: string; // the existing record's title/name (plaintext, local only)
  status?: string;
  similarity: number;
}

// Scan candidate rows (already decrypted) for likely duplicates of `value`
// on `field` ("title" or "name"). Returns the top matches, best first.
export function findPossibleDuplicates(
  value: string,
  rows: Array<Record<string, unknown>>,
  field: string,
  threshold: number = DUPLICATE_THRESHOLD,
  max = 5
): DuplicateHit[] {
  const hits: DuplicateHit[] = [];
  for (const row of rows) {
    const existing = row?.[field];
    if (typeof existing !== "string" || !existing.trim()) continue;
    const score = similarity(value, existing);
    if (score >= threshold) {
      hits.push({
        id: String(row._id ?? ""),
        title: existing,
        status: typeof row.status === "string" ? row.status : undefined,
        similarity: Math.round(score * 100) / 100,
      });
    }
  }
  hits.sort((x, y) => y.similarity - x.similarity);
  return hits.slice(0, max);
}
