// E2E: the create_* duplicate guard over REAL MCP stdio against a MOCK Nest.
//
// Proves, through the shipped dist/ entry:
//   1) create_task with a title that fuzzy-matches an OPEN task is soft-
//      blocked: returns created:false + reason "possible_duplicate" +
//      possibleDuplicates (no POST reaches the server).
//   2) The same call with allowDuplicate:true creates normally (POST arrives,
//      allowDuplicate never leaks into the payload).
//   3) A genuinely new title creates without friction ({created:true}).
//   4) DONE tasks are not duplicate candidates.
//   5) create_task's input schema exposes allowDuplicate; its description
//      leads with the search-first rule.
//
// Uses the same encrypted mock-Nest pattern as e2e-fast-connect.mjs. Never
// touches prod.

import http from "node:http";
import { fileURLToPath } from "node:url";
import path from "node:path";

import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StdioClientTransport } from "@modelcontextprotocol/sdk/client/stdio.js";

import { generateDek } from "../dist/crypto/primitives.js";
import { wrapDek } from "../dist/crypto/envelope.js";
import { derivePasswordKekNew } from "../dist/crypto/kek/password.js";
import { buildWritePayload } from "../dist/crypto/crmData.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ENTRY = path.join(__dirname, "..", "dist", "index.js");
const PASSWORD = "correct horse battery staple 42";

let pass = 0,
  fail = 0;
const ok = (name, cond) => {
  if (cond) {
    pass++;
    console.log("  PASS", name);
  } else {
    fail++;
    console.log("  FAIL", name);
  }
};

// ---- wrapped DEK + encrypted tasks the mock serves --------------------------
const dek = generateDek();
const kekRes = await derivePasswordKekNew(PASSWORD);
const wrapped = await wrapDek(kekRes.kek, dek, {
  method: "password",
  binding: "password",
  kdfSalt: kekRes.kdfSalt,
  kdf: kekRes.kdf,
  dekVersion: 1,
});
const wrapRecord = {
  method: "password",
  binding: "password",
  kdfSalt: wrapped.kdfSalt,
  wrappedKey: wrapped.wrappedKey,
  iv: wrapped.iv,
  authTag: wrapped.authTag,
  kdf: wrapped.kdf,
  dekVersion: wrapped.dekVersion,
};

async function encTask(_id, title, status) {
  const payload = await buildWritePayload(
    "task",
    { encrypted: true, dek, dekVersion: 1 },
    { title, status },
    { title, status }
  );
  return { _id, ...payload };
}

// The real incident, replayed: the review task is OPEN; an identically-themed
// DONE task must NOT count as a candidate.
const openReview = await encTask(
  "t-open",
  "Review ambassador applications , decide accept / trial / pass",
  "in_progress"
);
const doneDupe = await encTask(
  "t-done",
  "Ambassador swipe sprint (old, merged)",
  "done"
);

const posts = []; // capture what actually reaches the "server"

const envelope = (data) => JSON.stringify({ data, error: null });

function startMockNest() {
  return new Promise((resolve) => {
    const server = http.createServer((req, res) => {
      const url = req.url || "";
      res.setHeader("Content-Type", "application/json");
      if (url.startsWith("/api/keys/bridge-wrap")) {
        res.end(
          envelope({
            encState: "encrypted",
            scopes: ["crm:read.full", "crm:write", "tasks:write"],
            hasPasswordWrap: true,
            wrap: wrapRecord,
          })
        );
        return;
      }
      if (url.startsWith("/api/tasks") && req.method === "GET") {
        res.end(envelope([openReview, doneDupe]));
        return;
      }
      if (url.startsWith("/api/tasks") && req.method === "POST") {
        let body = "";
        req.on("data", (c) => (body += c));
        req.on("end", () => {
          const doc = JSON.parse(body);
          posts.push(doc);
          res.end(envelope({ _id: `created-${posts.length}`, ...doc }));
        });
        return;
      }
      res.statusCode = 404;
      res.end(envelope(null));
    });
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({ server, url: `http://127.0.0.1:${port}` });
    });
  });
}

const { server, url } = await startMockNest();

try {
  const transport = new StdioClientTransport({
    command: process.execPath,
    args: [ENTRY],
    env: {
      ...process.env,
      NEST_API_URL: url,
      NEST_API_KEY: "nest_test_key",
      NEST_PASSWORD: PASSWORD,
      NEST_NON_INTERACTIVE: "1",
    },
    stderr: "ignore",
  });
  const client = new Client({ name: "e2e", version: "1.0.0" }, { capabilities: {} });
  await client.connect(transport);

  // 5) schema + description
  const tools = await client.listTools();
  const createTask = tools.tools.find((t) => t.name === "create_task");
  ok("create_task exists", !!createTask);
  ok(
    "create_task schema has allowDuplicate",
    !!createTask?.inputSchema?.properties?.allowDuplicate
  );
  ok(
    "create_task description leads with SEARCH FIRST",
    (createTask?.description ?? "").startsWith("SEARCH FIRST")
  );
  ok(
    "all create_* have allowDuplicate + search-first lead",
    tools.tools
      .filter((t) => t.name.startsWith("create_"))
      .every(
        (t) =>
          !!t.inputSchema?.properties?.allowDuplicate &&
          t.description.startsWith("SEARCH FIRST")
      )
  );
  ok(
    "get_digest keeps source-of-truth framing",
    (tools.tools.find((t) => t.name === "get_digest")?.description ?? "").includes(
      "source of truth"
    )
  );

  const call = async (name, args) => {
    const res = await client.callTool({ name, arguments: args });
    return { res, body: JSON.parse(res.content?.[0]?.text ?? "null") };
  };

  // 1) the incident replay: soft-blocked, nothing POSTed
  {
    const { res, body } = await call("create_task", {
      title: "Ambassador swipe sprint",
    });
    ok("dupe create is NOT a protocol error", res.isError !== true);
    ok("dupe create returns created:false", body?.created === false);
    ok("reason is possible_duplicate", body?.reason === "possible_duplicate");
    ok(
      "possibleDuplicates carries the OPEN review task",
      Array.isArray(body?.possibleDuplicates) &&
        body.possibleDuplicates.some(
          (d) => d.id === "t-open" && d.status === "in_progress"
        )
    );
    ok(
      "hint mentions update_task and allowDuplicate",
      typeof body?.hint === "string" &&
        body.hint.includes("update_task") &&
        body.hint.includes("allowDuplicate")
    );
    ok("no POST reached the server", posts.length === 0);
  }

  // 2) override with allowDuplicate:true
  {
    const { body } = await call("create_task", {
      title: "Ambassador swipe sprint",
      allowDuplicate: true,
    });
    ok("override creates", body?.created === true && !!body?.record);
    ok("override POSTed exactly once", posts.length === 1);
    ok(
      "allowDuplicate never sent to the server",
      !("allowDuplicate" in (posts[0] ?? {}))
    );
    ok(
      "server stored ciphertext (title blanked + enc blob)",
      posts[0]?.title === "" && !!posts[0]?.enc
    );
  }

  // 3) genuinely new title sails through
  {
    const { body } = await call("create_task", {
      title: "Book flights to Chiang Mai",
    });
    ok("new task creates without friction", body?.created === true);
    ok("new task POSTed", posts.length === 2);
  }

  // 4) done tasks are not candidates: a title matching ONLY the done task
  {
    const { body } = await call("create_task", {
      title: "Ambassador swipe sprint (old, merged)",
    });
    // it still matches the OPEN review task via the subject rule? No: it must
    // block or pass purely on OPEN candidates. The exact-done-title contains
    // "ambassador", so the open review task may legitimately flag — what we
    // assert is that the DONE task itself is never cited as the duplicate.
    const cites = (body?.possibleDuplicates ?? []).map((d) => d.id);
    ok("done task never cited as a duplicate", !cites.includes("t-done"));
  }

  await transport.close();
} finally {
  server.close();
}

console.log(`\n${pass} passed, ${fail} failed`);
process.exit(fail ? 1 : 0);
