// Dedup guard scoring tests — exercises the SAME compiled module the bridge
// ships in dist/. Cases use REAL titles from the live board (2026-07) plus the
// incident that motivated the guard: create_task("Ambassador swipe sprint")
// while "Review ambassador applications , decide accept / trial / pass" was
// already in_progress.

import {
  similarity,
  findPossibleDuplicates,
  DUPLICATE_THRESHOLD,
} from "../dist/dedup.js";

let pass = 0,
  fail = 0;
const ok = (name, cond, extra = "") => {
  if (cond) {
    pass++;
    console.log("  PASS", name, extra);
  } else {
    fail++;
    console.log("  FAIL", name, extra);
  }
};

const T = DUPLICATE_THRESHOLD;
const flags = (a, b) => similarity(a, b) >= T;
const score = (a, b) => similarity(a, b).toFixed(2);

// ---- MUST FLAG (likely duplicates) ----------------------------------------

// The real incident (board titles verbatim).
ok(
  "incident: Ambassador swipe sprint vs Review ambassador applications",
  flags(
    "Ambassador swipe sprint",
    "Review ambassador applications , decide accept / trial / pass"
  ),
  `(score ${score("Ambassador swipe sprint", "Review ambassador applications , decide accept / trial / pass")})`
);

// Same task, shorter phrasing (whole-string containment).
ok(
  "containment: Review ambassador applications (short) vs full board title",
  flags(
    "Review ambassador applications",
    "Review ambassador applications , decide accept / trial / pass"
  )
);

// Reworded (token overlap + inflection: application/applications).
ok(
  "reworded: Ambassador application review vs full board title",
  flags(
    "Ambassador application review",
    "Review ambassador applications , decide accept / trial / pass"
  )
);

// Real open task, near-identical paraphrase.
ok(
  "paraphrase: Send triangulated product feedback vs real open task",
  flags(
    "Send triangulated product feedback",
    "Send consolidated (triangulated) product feedback"
  )
);

// Real open task, prefix paraphrase.
ok(
  "prefix: VIP program finalise emails vs real open task",
  flags(
    "VIP program: finalise emails",
    "VIP program , finalise emails + publish FAQ on deploy"
  )
);

// Exact resubmit.
ok(
  "exact: identical title",
  similarity(
    "KYC hyperlocalization PRD: finalize + get Nate's input, then circulate",
    "KYC hyperlocalization PRD: finalize + get Nate's input, then circulate"
  ) === 1
);

// People/merchant names: punctuation + suffix noise.
ok("person: John Tan vs John Tan (Jupiter)", flags("John Tan", "John Tan (Jupiter)"));
ok(
  "merchant: Krungthep Coffee vs Krungthep Coffee Roasters",
  flags("Krungthep Coffee", "Krungthep Coffee Roasters")
);

// ---- MUST NOT FLAG (genuinely distinct) ------------------------------------

// The spec's named non-duplicate pair.
ok(
  "distinct: Set July targets vs Review applications",
  !flags("Set July targets", "Review applications"),
  `(score ${score("Set July targets", "Review applications")})`
);

// Two REAL distinct open tasks that share only the generic "review".
ok(
  "distinct: Review user feedback (Brazil) vs Review ambassador applications",
  !flags(
    "Review user feedback (Brazil form + field)",
    "Review ambassador applications , decide accept / trial / pass"
  )
);

// Two REAL distinct open tasks sharing generic send/feedback.
ok(
  "distinct: consolidated feedback vs Brazil user feedback",
  !flags(
    "Send consolidated (triangulated) product feedback",
    "Review user feedback (Brazil form + field)"
  )
);

// Two REAL distinct done tasks sharing the merch/designer context words.
ok(
  "distinct: two different merch-designer tasks",
  !flags(
    "Merch: send designer item templates + dimensions (tote, polo, pin)",
    "Merch: give designer the 'fun'/niche sticker concept"
  )
);

// Two REAL distinct open tasks, zero subject overlap.
ok(
  "distinct: regional anchors vs aggrieved survey replies",
  !flags(
    "Stand up regional anchors (400 USDC/month)",
    "Revisit aggrieved survey replies , KIV to ~Jul 17, offer exclusive refreshed-campaign access"
  )
);

// Generic verb overlap only.
ok("distinct: Ship PBW report vs Ship care packs", !flags("Ship PBW report", "Ship care packs"));

// Different people.
ok("distinct people: John Tan vs John Lim", !flags("John Tan", "John Lim"));

// Real-board FP found in a full-board simulation: "refresh" must not
// prefix-fuzzy-match "refreshed-campaign" on the strong-subject rule.
ok(
  "distinct: Hoard widget refresh vs refreshed-campaign survey task",
  !flags(
    "Hoard: fix widget refresh",
    "Revisit aggrieved survey replies , KIV to ~Jul 17, offer exclusive refreshed-campaign access"
  )
);

// ---- findPossibleDuplicates plumbing ---------------------------------------

const board = [
  {
    _id: "t1",
    title: "Review ambassador applications , decide accept / trial / pass",
    status: "in_progress",
  },
  { _id: "t2", title: "Review user feedback (Brazil form + field)", status: "in_progress" },
  { _id: "t3", title: "Stand up regional anchors (400 USDC/month)", status: "todo" },
];
const hits = findPossibleDuplicates("Ambassador swipe sprint", board, "title");
ok("findPossibleDuplicates: exactly the ambassador task", hits.length === 1 && hits[0].id === "t1");
ok(
  "findPossibleDuplicates: hit carries title/status/similarity",
  hits[0].title.startsWith("Review ambassador") &&
    hits[0].status === "in_progress" &&
    hits[0].similarity >= T
);
const none = findPossibleDuplicates("Book flights to Chiang Mai", board, "title");
ok("findPossibleDuplicates: unrelated title returns no hits", none.length === 0);
ok(
  "findPossibleDuplicates: rows missing the field are skipped",
  findPossibleDuplicates("Anything", [{ _id: "x", status: "todo" }], "title").length === 0
);

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
