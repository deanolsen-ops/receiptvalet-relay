// Run with:  npm test   (Node 20 or newer; no Cloudflare account needed)
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { test } from "node:test";
import { Aes256Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core";
import worker, {
  CLAUDE_EFFORT, CLAUDE_MAX_TOKENS, CLAUDE_MODEL, HPKE_INFO, MAX_MESSAGE_BYTES, MAX_READ_BYTES, MONTHLY_CAP_MICRODOLLARS, PUBLIC_KEY_BYTES,
  BUDGET_ALERT_PERCENTS, PHONE_ALERT_READS,
  READS_PER_PHONE, RETENTION_MS, UNCOUNTED_READ_MICRODOLLARS, alertsFor, cleanName, costMicrodollars, localPart, monthOf, policedRequest, seal,
} from "../src/worker.js";
import { CONTACT, OPERATOR, PRIVACY_EFFECTIVE, privacyPage } from "../src/privacy.js";
import { CAPTIONS_KEY, VIDEO_KEY, setupVideoPage } from "../src/setupvideo.js";

const suite = new CipherSuite({ kem: new DhkemP256HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes256Gcm() });
const DOMAIN = "receiptvalet.email";
const INVITE = "test-invite";

/** Just enough of an R2 bucket, in memory. */
class FakeBucket {
  store = new Map();
  async put(key, value) {
    const bytes = typeof value === "string" ? new TextEncoder().encode(value) : new Uint8Array(value);
    this.store.set(key, bytes);
  }
  async get(key, options = {}) {
    const bytes = this.store.get(key);
    if (!bytes) return null;
    // As R2 does: a Range header in the headers handed over reads that piece only.
    const asked = options.range instanceof Headers ? /^bytes=(\d+)-(\d*)$/.exec(options.range.get("range") ?? "") : null;
    if (asked) {
      const offset = Number(asked[1]);
      if (offset >= bytes.length) throw new Error("range not satisfiable");
      const end = asked[2] === "" ? bytes.length - 1 : Math.min(Number(asked[2]), bytes.length - 1);
      const piece = bytes.slice(offset, end + 1);
      return { key, size: bytes.length, body: piece, range: { offset, length: piece.length }, httpEtag: '"fake"' };
    }
    return { key, size: bytes.length, body: bytes, httpEtag: '"fake"', text: async () => new TextDecoder().decode(bytes) };
  }
  async head(key) {
    return this.store.has(key) ? { key, size: this.store.get(key).length } : null;
  }
  async delete(key) {
    this.store.delete(key);
  }
  async list({ prefix = "" } = {}) {
    const objects = [...this.store.keys()].filter((k) => k.startsWith(prefix)).sort()
      .map((key) => ({ key, size: this.store.get(key).length }));
    return { objects, truncated: false };
  }
}

function newEnv() {
  return { BUCKET: new FakeBucket(), DOMAIN, INVITE_CODE: INVITE };
}

function b64(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)));
}

async function newPhone() {
  const keys = await suite.kem.generateKeyPair();
  const publicKey = new Uint8Array(await suite.kem.serializePublicKey(keys.publicKey));
  return { keys, publicKey };
}

async function open(phone, local, sealed) {
  const recipient = await suite.createRecipientContext({
    recipientKey: phone.keys.privateKey,
    enc: sealed.slice(0, PUBLIC_KEY_BYTES).buffer,
    info: HPKE_INFO,
  });
  return new Uint8Array(await recipient.open(sealed.slice(PUBLIC_KEY_BYTES).buffer, new TextEncoder().encode(local)));
}

function call(env, method, path, { token, body } = {}) {
  const headers = {};
  if (token) headers.authorization = `Bearer ${token}`;
  if (body) headers["content-type"] = "application/json";
  return worker.fetch(new Request(`https://api.${DOMAIN}${path}`, { method, headers, body: body && JSON.stringify(body) }), env);
}

async function register(env, phone, name = "Olsen", invite = INVITE) {
  return call(env, "POST", "/register", { body: { invite, name, publicKey: b64(phone.publicKey) } });
}

function fakeEmail(to, text, rawSize) {
  const bytes = new TextEncoder().encode(text);
  return {
    to,
    from: "someone@example.com",
    rawSize: rawSize ?? bytes.length,
    raw: new Response(bytes).body,
    rejected: null,
    setReject(reason) { this.rejected = reason; },
  };
}

const RECEIPT = "From: Lyft <no-reply@lyft.example>\r\nSubject: Your ride\r\n\r\nTotal charged $23.41\r\n";

test("register → receive → list → download → decrypt → delete", async () => {
  const env = newEnv();
  const phone = await newPhone();
  const response = await register(env, phone);
  assert.equal(response.status, 201);
  const { address, token } = await response.json();
  assert.match(address, /^olsen-[a-z2-9]{6}@receiptvalet\.email$/);
  const local = address.split("@")[0];

  const mail = fakeEmail(address, RECEIPT);
  await worker.email(mail, env);
  assert.equal(mail.rejected, null);

  const list = await (await call(env, "GET", "/inbox", { token })).json();
  assert.equal(list.messages.length, 1);

  const download = await call(env, "GET", `/inbox/${list.messages[0].id}`, { token });
  assert.equal(download.status, 200);
  const sealed = new Uint8Array(await download.arrayBuffer());
  assert.equal(new TextDecoder().decode(await open(phone, local, sealed)), RECEIPT);

  assert.equal((await call(env, "DELETE", `/inbox/${list.messages[0].id}`, { token })).status, 204);
  assert.equal((await (await call(env, "GET", "/inbox", { token })).json()).messages.length, 0);
});

test("nothing readable is stored: not the body, the sender, the subject or the token", async () => {
  const env = newEnv();
  const phone = await newPhone();
  const { address, token } = await (await register(env, phone)).json();
  await worker.email(fakeEmail(address, RECEIPT), env);

  const everything = [...env.BUCKET.store.entries()]
    .map(([key, bytes]) => key + "\n" + Buffer.from(bytes).toString("latin1")).join("\n");
  for (const secret of ["23.41", "Lyft", "Your ride", "lyft.example", "someone@example.com", token]) {
    assert.ok(!everything.includes(secret), `found "${secret}" in storage`);
  }
});

test("the same email encrypts differently every time", async () => {
  const phone = await newPhone();
  const text = new TextEncoder().encode(RECEIPT);
  const a = await seal(phone.publicKey, "olsen-abcdef", text);
  const b = await seal(phone.publicKey, "olsen-abcdef", text);
  assert.notDeepEqual(a, b);
  assert.equal(a.length, PUBLIC_KEY_BYTES + text.length + 16); // encapsulated key + message + GCM tag
});

test("a ciphertext cannot be opened as if sent to another address, or by another phone", async () => {
  const phone = await newPhone();
  const other = await newPhone();
  const sealed = await seal(phone.publicKey, "olsen-abcdef", new TextEncoder().encode(RECEIPT));
  await assert.rejects(open(phone, "olsen-zzzzzz", sealed));
  await assert.rejects(open(other, "olsen-abcdef", sealed));
});

test("registration needs the invite code and a real P-256 public key", async () => {
  const env = newEnv();
  const phone = await newPhone();
  assert.equal((await register(env, phone, "Olsen", "wrong")).status, 403);
  assert.equal((await register(env, phone, "Olsen", "")).status, 403);

  const notAKey = new Uint8Array(PUBLIC_KEY_BYTES).fill(7);
  notAKey[0] = 4;
  const bad = await call(env, "POST", "/register", { body: { invite: INVITE, name: "x", publicKey: b64(notAKey) } });
  assert.equal(bad.status, 400);
  const short = await call(env, "POST", "/register", { body: { invite: INVITE, name: "x", publicKey: b64(phone.publicKey.slice(0, 33)) } });
  assert.equal(short.status, 400);
  assert.equal(env.BUCKET.store.size, 0);

  // With no invite code configured, nobody can register (a missing secret must not mean "open").
  const open = { ...newEnv(), INVITE_CODE: undefined };
  assert.equal((await register(open, phone, "Olsen", "")).status, 403);
});

test("mail to an unknown, malformed or foreign address bounces; nothing is stored", async () => {
  const env = newEnv();
  for (const to of ["nobody-abcdef@receiptvalet.email", "olsen@receiptvalet.email", "olsen-abcdef@elsewhere.example", "../reg-abcdef@receiptvalet.email"]) {
    const mail = fakeEmail(to, RECEIPT);
    await worker.email(mail, env);
    assert.match(mail.rejected, /does not exist/, to);
  }
  assert.equal(env.BUCKET.store.size, 0);
});

test("an oversize email bounces with a plain reason and is not stored", async () => {
  const env = newEnv();
  const phone = await newPhone();
  const { address, token } = await (await register(env, phone)).json();
  const mail = fakeEmail(address, RECEIPT, MAX_MESSAGE_BYTES + 1);
  await worker.email(mail, env);
  assert.match(mail.rejected, /too large/);
  assert.equal((await (await call(env, "GET", "/inbox", { token })).json()).messages.length, 0);
});

test("a token only reaches its own inbox", async () => {
  const env = newEnv();
  const alice = await newPhone();
  const bob = await newPhone();
  const a = await (await register(env, alice, "Alice")).json();
  const b = await (await register(env, bob, "Bob")).json();
  await worker.email(fakeEmail(a.address, RECEIPT), env);

  const aliceList = await (await call(env, "GET", "/inbox", { token: a.token })).json();
  const id = aliceList.messages[0].id;
  assert.equal((await (await call(env, "GET", "/inbox", { token: b.token })).json()).messages.length, 0);
  assert.equal((await call(env, "GET", `/inbox/${id}`, { token: b.token })).status, 404);
  await call(env, "DELETE", `/inbox/${id}`, { token: b.token }); // must not delete Alice's mail
  assert.equal((await call(env, "GET", `/inbox/${id}`, { token: a.token })).status, 200);

  assert.equal((await call(env, "GET", "/inbox")).status, 401);
  assert.equal((await call(env, "GET", "/inbox", { token: "not-a-token" })).status, 401);
  assert.equal((await call(env, "GET", "/inbox/..%2F..%2Freg", { token: a.token })).status, 404);
});

test("mail older than 7 days is not handed out and is deleted", async () => {
  const env = newEnv();
  const phone = await newPhone();
  const { address, token } = await (await register(env, phone)).json();
  const local = address.split("@")[0];
  const old = Date.now() - RETENTION_MS - 60_000;
  const oldKey = `mail/${local}/${old}-00000000-0000-4000-8000-000000000000`;
  await env.BUCKET.put(oldKey, new Uint8Array(100));
  await worker.email(fakeEmail(address, RECEIPT), env);

  assert.equal((await call(env, "GET", `/inbox/${oldKey.split("/")[2]}`, { token })).status, 404);
  const list = await (await call(env, "GET", "/inbox", { token })).json();
  assert.equal(list.messages.length, 1);
  assert.equal(env.BUCKET.store.has(oldKey), false);

  // The daily clean-up does the same without anyone asking.
  await env.BUCKET.put(oldKey, new Uint8Array(100));
  await worker.scheduled({}, env);
  assert.equal(env.BUCKET.store.has(oldKey), false);
  assert.equal([...env.BUCKET.store.keys()].filter((k) => k.startsWith("mail/")).length, 1);
});

test("unregistering removes the address, its token and its waiting mail", async () => {
  const env = newEnv();
  const phone = await newPhone();
  const { address, token } = await (await register(env, phone)).json();
  await worker.email(fakeEmail(address, RECEIPT), env);
  assert.equal((await call(env, "DELETE", "/registration", { token })).status, 204);
  assert.equal(env.BUCKET.store.size, 0);
  assert.equal((await call(env, "GET", "/inbox", { token })).status, 401);
  const mail = fakeEmail(address, RECEIPT);
  await worker.email(mail, env);
  assert.match(mail.rejected, /does not exist/);
});

test("names and addresses are cleaned", () => {
  assert.equal(cleanName("Dr. O'Brien-Smith"), "drobriensmith");
  assert.equal(cleanName("Olsen"), "olsen");
  assert.equal(cleanName("   "), "receipts");
  assert.equal(cleanName(undefined), "receipts");
  assert.equal(cleanName("a".repeat(50)).length, 20);
  assert.equal(localPart("Olsen-K4M2XQ@ReceiptValet.Email", DOMAIN), "olsen-k4m2xq");
  assert.equal(localPart("olsen-k4m2xq@receipts.receiptvalet.email", DOMAIN), null);
});

test("the Worker never logs", () => {
  const source = readFileSync(new URL("../src/worker.js", import.meta.url), "utf8");
  const code = source.split("\n").filter((line) => !line.trim().startsWith("//")).join("\n");
  assert.ok(!/console\s*\./.test(code), "console call found in worker.js");
});

// ---------------------------------------------------------------------------------------------
// Claude through the relay (POST /read)
// ---------------------------------------------------------------------------------------------

const CLAUDE_KEY = "test-anthropic-key";
const PICTURE = "UElDVFVSRS1PRi1BLVJFQ0VJUFQ=";   // stands for the receipt's picture, in base64
const PAGE_TEXT = "Harlan's Steak & Chop House  Total Due $772.50";

/** What the app sends: its instructions, its one tool, one user message with the picture and the text. */
function readRequest(extra = {}) {
  return {
    model: "some-other-model",
    max_tokens: 100000,
    system: "You extract fields from receipt photos.",
    tools: [{ name: "receipt_fields", description: "Record the fields.", input_schema: { type: "object", properties: {} } }],
    messages: [{
      role: "user",
      content: [
        { type: "image", source: { type: "base64", media_type: "image/jpeg", data: PICTURE } },
        { type: "text", text: PAGE_TEXT },
      ],
    }],
    ...extra,
  };
}

const CLAUDE_ANSWER = {
  id: "msg_test", model: CLAUDE_MODEL, role: "assistant",
  content: [{ type: "tool_use", name: "receipt_fields", input: { vendor: "Harlan's", total: 772.5 } }],
  usage: { input_tokens: 2400, output_tokens: 150 },
};

/** Puts a pretend Anthropic in place of the network for one test; `calls` records what was sent to it. */
async function withAnthropic(respond, body) {
  const calls = [];
  const real = globalThis.fetch;
  globalThis.fetch = async (url, init) => {
    calls.push({ url: String(url), headers: init.headers, body: JSON.parse(init.body) });
    return respond();
  };
  try {
    return await body(calls);
  } finally {
    globalThis.fetch = real;
  }
}

const answering = (object, status = 200) => () => new Response(JSON.stringify(object), { status, headers: { "content-type": "application/json" } });

async function registeredPhone(env, name = "Olsen") {
  const phone = await newPhone();
  const { address, token } = await (await register(env, phone, name)).json();
  return { token, local: address.split("@")[0] };
}

function claudeEnv() {
  return { ...newEnv(), ANTHROPIC_API_KEY: CLAUDE_KEY };
}

async function stored(env, key) {
  const object = await env.BUCKET.get(key);
  return object ? JSON.parse(await object.text()) : null;
}

test("a registered phone's receipt is read by Claude: the Worker sets the model, its effort, the answer's length and the key", async () => {
  const env = claudeEnv();
  const { token, local } = await registeredPhone(env);
  await withAnthropic(answering(CLAUDE_ANSWER), async (calls) => {
    const reply = await call(env, "POST", "/read", { token, body: readRequest({ tool_choice: { type: "any" }, stream: true, output_config: { effort: "max" } }) });
    assert.equal(reply.status, 200);
    assert.equal(reply.headers.get("cache-control"), "no-store");
    const result = await reply.json();
    assert.deepEqual(result.answer, CLAUDE_ANSWER);
    assert.equal(result.reads, 1);
    assert.equal(result.readsLimit, READS_PER_PHONE);

    assert.equal(calls.length, 1);
    assert.equal(calls[0].url, "https://api.anthropic.com/v1/messages");
    assert.equal(calls[0].headers["x-api-key"], CLAUDE_KEY);
    assert.equal(calls[0].headers["anthropic-version"], "2023-06-01");
    const sent = calls[0].body;
    assert.equal(sent.model, CLAUDE_MODEL, "the phone's choice of model is not used");
    assert.equal(sent.max_tokens, CLAUDE_MAX_TOKENS, "nor its length of answer");
    assert.deepEqual(sent.output_config, { effort: CLAUDE_EFFORT }, "nor its effort");
    assert.deepEqual(Object.keys(sent).sort(), ["max_tokens", "messages", "model", "output_config", "system", "tools"], "tool_choice and stream are dropped");
    assert.deepEqual(sent.messages, readRequest().messages);
    assert.deepEqual(sent.tools, readRequest().tools);
  });

  // 2,400 tokens in at $2 a million and 150 out at $10 a million: 0.63 of a cent.
  const month = monthOf(Date.now());
  assert.deepEqual(await stored(env, `usage/${month}/total`), { microdollars: 2400 * 2 + 150 * 10, reads: 1 });
  assert.deepEqual(await stored(env, `usage/${month}/phone/${local}`), { reads: 1 });
});

test("a read stores two counts and nothing of the receipt, the answer or the key", async () => {
  const env = claudeEnv();
  const { token } = await registeredPhone(env);
  const before = new Set(env.BUCKET.store.keys());
  await withAnthropic(answering(CLAUDE_ANSWER), async () => {
    assert.equal((await call(env, "POST", "/read", { token, body: readRequest() })).status, 200);
  });
  const added = [...env.BUCKET.store.keys()].filter((key) => !before.has(key));
  assert.equal(added.length, 2);
  assert.ok(added.every((key) => key.startsWith("usage/")));
  const everything = [...env.BUCKET.store.entries()].map(([key, bytes]) => key + new TextDecoder().decode(bytes)).join("\n");
  for (const secret of [PICTURE, "Harlan", "772.50", "772.5", "receipt_fields", CLAUDE_KEY, token]) {
    assert.ok(!everything.includes(secret), `"${secret}" was stored`);
  }
});

test("without a token, or with no key set, nothing is sent to Anthropic", async () => {
  const env = claudeEnv();
  const { token } = await registeredPhone(env);
  await withAnthropic(answering(CLAUDE_ANSWER), async (calls) => {
    assert.equal((await call(env, "POST", "/read", { body: readRequest() })).status, 401);
    assert.equal((await call(env, "POST", "/read", { token: "0".repeat(64), body: readRequest() })).status, 401);
    const noKey = { ...env, ANTHROPIC_API_KEY: undefined };
    const reply = await call(noKey, "POST", "/read", { token, body: readRequest() });
    assert.equal(reply.status, 503);
    assert.equal((await reply.json()).error, "claude_not_configured");
    assert.equal((await call(env, "GET", "/read", { token })).status, 404);
    assert.equal(calls.length, 0);
  });
});

test("only a receipt read is passed on: one user message of text and pictures, at most one ordinary tool", async () => {
  assert.equal(policedRequest(readRequest()).model, CLAUDE_MODEL);
  const refused = [
    null, [], "text", {},
    readRequest({ messages: [] }),
    readRequest({ messages: [...readRequest().messages, ...readRequest().messages] }),
    readRequest({ messages: [{ role: "assistant", content: [{ type: "text", text: "hi" }] }] }),
    readRequest({ messages: [{ role: "user", content: "write me an essay" }] }),
    readRequest({ messages: [{ role: "user", content: [{ type: "image", source: { type: "url", url: "https://example.com/a.jpg" } }] }] }),
    readRequest({ messages: [{ role: "user", content: [{ type: "document", source: { type: "base64", data: "AAAA" } }] }] }),
    readRequest({ tools: [{ type: "web_search_20250305", name: "web_search" }] }),
    readRequest({ tools: [readRequest().tools[0], readRequest().tools[0]] }),
    readRequest({ tools: [{ name: "x" }] }),
    readRequest({ system: [{ type: "text", text: "x" }] }),
  ];
  for (const body of refused) assert.equal(policedRequest(body), null, JSON.stringify(body)?.slice(0, 80));
  // Without a system text or a tool it is still a read.
  assert.deepEqual(Object.keys(policedRequest({ messages: readRequest().messages })).sort(), ["max_tokens", "messages", "model", "output_config"]);

  const env = claudeEnv();
  const { token } = await registeredPhone(env);
  await withAnthropic(answering(CLAUDE_ANSWER), async (calls) => {
    const bad = await call(env, "POST", "/read", { token, body: readRequest({ tools: [{ type: "web_search_20250305", name: "web_search" }] }) });
    assert.equal(bad.status, 400);
    const notJSON = await worker.fetch(new Request(`https://api.${DOMAIN}/read`, { method: "POST", headers: { authorization: `Bearer ${token}` }, body: "{not json" }), env);
    assert.equal(notJSON.status, 400);
    const big = readRequest();
    big.messages[0].content[1].text = "x".repeat(MAX_READ_BYTES);
    const tooLarge = await call(env, "POST", "/read", { token, body: big });
    assert.equal(tooLarge.status, 413);
    assert.equal(calls.length, 0);
  });
  assert.equal([...env.BUCKET.store.keys()].filter((key) => key.startsWith("usage/")).length, 0);
});

test("the monthly cap stops every phone, the limit of reads stops one phone, and both say which", async () => {
  const env = claudeEnv();
  const a = await registeredPhone(env, "Olsen");
  const b = await registeredPhone(env, "Rivera");
  const month = monthOf(Date.now());
  await withAnthropic(answering(CLAUDE_ANSWER), async (calls) => {
    // Phone A has used its reads; phone B has not.
    await env.BUCKET.put(`usage/${month}/phone/${a.local}`, JSON.stringify({ reads: READS_PER_PHONE }));
    const limited = await call(env, "POST", "/read", { token: a.token, body: readRequest() });
    assert.equal(limited.status, 429);
    assert.equal((await limited.json()).error, "phone_limit");
    assert.equal(calls.length, 0);
    assert.equal((await call(env, "POST", "/read", { token: b.token, body: readRequest() })).status, 200);
    assert.equal(calls.length, 1);

    // One read short of the limit still goes through, and is the last.
    await env.BUCKET.put(`usage/${month}/phone/${b.local}`, JSON.stringify({ reads: READS_PER_PHONE - 1 }));
    assert.equal((await (await call(env, "POST", "/read", { token: b.token, body: readRequest() })).json()).reads, READS_PER_PHONE);
    assert.equal((await call(env, "POST", "/read", { token: b.token, body: readRequest() })).status, 429);
    assert.equal(calls.length, 2);

    // Last month's count does not carry over.
    await env.BUCKET.put(`usage/${month}/phone/${b.local}`, JSON.stringify({ reads: 0 }));
    await env.BUCKET.put(`usage/2020-01/phone/${b.local}`, JSON.stringify({ reads: READS_PER_PHONE }));
    assert.equal((await call(env, "POST", "/read", { token: b.token, body: readRequest() })).status, 200);

    // The cap is for everyone together.
    const sent = calls.length;
    await env.BUCKET.put(`usage/${month}/total`, JSON.stringify({ microdollars: MONTHLY_CAP_MICRODOLLARS, reads: 300 }));
    const capped = await call(env, "POST", "/read", { token: b.token, body: readRequest() });
    assert.equal(capped.status, 429);
    assert.equal((await capped.json()).error, "monthly_cap");
    await env.BUCKET.put(`usage/${month}/total`, JSON.stringify({ microdollars: MONTHLY_CAP_MICRODOLLARS - 1, reads: 300 }));
    assert.equal((await call(env, "POST", "/read", { token: b.token, body: readRequest() })).status, 200);
    assert.equal(calls.length, sent + 1);
    assert.equal((await stored(env, `usage/${month}/total`)).microdollars, MONTHLY_CAP_MICRODOLLARS - 1 + 6300);
  });
});

test("a read that fails is not counted, and only the kind of failure goes back", async () => {
  const env = claudeEnv();
  const { token } = await registeredPhone(env);
  const overloaded = { type: "error", error: { type: "overloaded_error", message: "Overloaded: details that stay with the Worker" } };
  await withAnthropic(answering(overloaded, 529), async () => {
    const reply = await call(env, "POST", "/read", { token, body: readRequest() });
    assert.equal(reply.status, 502);
    assert.deepEqual(await reply.json(), { error: "claude_failed", status: 529, kind: "overloaded_error" });
  });
  await withAnthropic(() => { throw new TypeError("network down"); }, async () => {
    const reply = await call(env, "POST", "/read", { token, body: readRequest() });
    assert.equal(reply.status, 502);
    assert.equal((await reply.json()).error, "claude_unreachable");
  });
  assert.equal([...env.BUCKET.store.keys()].filter((key) => key.startsWith("usage/")).length, 0);
});

test("what a read costs is worked out from the token counts in the answer", () => {
  assert.equal(costMicrodollars({ input_tokens: 2400, output_tokens: 150 }), 6300);
  assert.equal(costMicrodollars({ input_tokens: 1_000_000, output_tokens: 0 }), 2_000_000, "$2 per million tokens in");
  assert.equal(costMicrodollars({ input_tokens: 0, output_tokens: 1_000_000 }), 10_000_000, "$10 per million tokens out");
  assert.equal(costMicrodollars({ input_tokens: 100, cache_creation_input_tokens: 50, cache_read_input_tokens: 50, output_tokens: 0 }), 400);
  assert.equal(costMicrodollars({ input_tokens: -5, output_tokens: "many" }), 0);
  assert.equal(costMicrodollars(undefined), UNCOUNTED_READ_MICRODOLLARS, "an answer without counts is not free");
  assert.equal(monthOf(Date.UTC(2026, 10, 30, 23, 59)), "2026-11");
  assert.equal(monthOf(Date.UTC(2026, 11, 1, 0, 0)), "2026-12");
});

test("the daily clean-up deletes the per-address counts of months that are over and keeps the totals", async () => {
  const env = claudeEnv();
  const month = monthOf(Date.now());
  for (const key of ["usage/2020-01/total", "usage/2020-01/phone/olsen-abc234", `usage/${month}/total`, `usage/${month}/phone/olsen-abc234`]) {
    await env.BUCKET.put(key, JSON.stringify({ reads: 3 }));
  }
  await worker.scheduled({}, env);
  assert.deepEqual([...env.BUCKET.store.keys()].sort(), ["usage/2020-01/total", `usage/${month}/phone/olsen-abc234`, `usage/${month}/total`].sort());
});

// ---------------------------------------------------------------------------------------------
// Alerts to the operator
// ---------------------------------------------------------------------------------------------

/** Stands for the send_email binding: keeps what was sent, or refuses as Cloudflare would. */
function fakeAlerts(refuseWith) {
  const sent = [];
  return {
    sent,
    async send(message) {
      if (refuseWith) throw Object.assign(new Error("refused"), { code: refuseWith });
      sent.push(message);
      return { messageId: "test" };
    },
  };
}

const OPERATOR_ADDRESS = "operator@example.com";

test("each mark is reported once: 45 and 60 reads for one address, 50%, 80% and 100% of the month's budget", () => {
  assert.deepEqual(PHONE_ALERT_READS, [45, READS_PER_PHONE]);
  assert.deepEqual(BUDGET_ALERT_PERCENTS, [50, 80, 100]);
  const at = (readsBefore, spentBefore, cost = 12_000) => alertsFor({
    address: `olsen-abc234@${DOMAIN}`, month: "2027-01", readsBefore, readsAfter: readsBefore + 1,
    spentBefore, spentAfter: spentBefore + cost, totalReads: 100,
  });
  assert.equal(at(10, 100_000).length, 0, "an ordinary read sends nothing");
  assert.equal(at(43, 100_000).length, 0);
  const near = at(44, 100_000);
  assert.equal(near.length, 1);
  assert.equal(near[0].subject, `Receipt Valet: olsen-abc234@${DOMAIN} has had 45 Claude reads this month`);
  assert.ok(near[0].text.includes(`45 of its ${READS_PER_PHONE} Claude reads`));
  assert.ok(near[0].text.includes("100 reads, $0.11 of $2.00 used"), near[0].text);
  assert.equal(at(45, 100_000).length, 0, "not again at 46");
  const full = at(READS_PER_PHONE - 1, 100_000);
  assert.equal(full.length, 1);
  assert.ok(full[0].subject.includes(`has used all ${READS_PER_PHONE} Claude reads`));

  const half = MONTHLY_CAP_MICRODOLLARS / 2;
  assert.equal(at(10, half - 12_000)[0].subject, "Receipt Valet: 50% of this month's budget for Claude is used");
  assert.equal(at(10, half).length, 0, "not again on the next read");
  assert.equal(at(10, MONTHLY_CAP_MICRODOLLARS * 0.8 - 1)[0].subject, "Receipt Valet: 80% of this month's budget for Claude is used");
  assert.equal(at(10, MONTHLY_CAP_MICRODOLLARS - 1)[0].subject, "Receipt Valet: this month's budget for Claude is used up");
  // One read can pass a mark of each kind: two emails.
  assert.equal(at(44, half - 1).length, 2);
});

test("the alert email goes to the operator alone, holds counts and nothing of the receipt, and cannot fail a read", async () => {
  const month = monthOf(Date.now());
  const alerts = fakeAlerts();
  const env = { ...claudeEnv(), ALERTS: alerts, ALERT_TO: OPERATOR_ADDRESS };
  const phone = await registeredPhone(env);
  await withAnthropic(answering(CLAUDE_ANSWER), async () => {
    // An ordinary read: no email.
    assert.equal((await call(env, "POST", "/read", { token: phone.token, body: readRequest() })).status, 200);
    assert.equal(alerts.sent.length, 0);

    // The 45th read of the month.
    await env.BUCKET.put(`usage/${month}/phone/${phone.local}`, JSON.stringify({ reads: 44 }));
    assert.equal((await call(env, "POST", "/read", { token: phone.token, body: readRequest() })).status, 200);
    assert.equal(alerts.sent.length, 1);
    const email = alerts.sent[0];
    assert.equal(email.to, OPERATOR_ADDRESS);
    assert.equal(email.from, `alerts@${DOMAIN}`);
    assert.ok(email.subject.includes(`${phone.local}@${DOMAIN}`));
    const everything = JSON.stringify(email);
    for (const secret of [PICTURE, PAGE_TEXT, "Harlan", "772.5", CLAUDE_KEY, phone.token]) {
      assert.ok(!everything.includes(secret), `the alert holds ${secret}`);
    }
    // Nothing more is stored than the two counts.
    assert.deepEqual([...env.BUCKET.store.keys()].filter((k) => k.startsWith("usage/")).sort(),
                     [`usage/${month}/phone/${phone.local}`, `usage/${month}/total`].sort());

    // An email Cloudflare refuses does not undo or fail the read.
    const refusing = { ...env, ALERTS: fakeAlerts("E_RECIPIENT_NOT_ALLOWED") };
    await env.BUCKET.put(`usage/${month}/phone/${phone.local}`, JSON.stringify({ reads: 44 }));
    const read = await call(refusing, "POST", "/read", { token: phone.token, body: readRequest() });
    assert.equal(read.status, 200);
    assert.equal((await read.json()).reads, 45);

    // Without the binding (as before Dec 27, 2026) a read is as it was.
    const without = claudeEnv();
    const other = await registeredPhone(without);
    await without.BUCKET.put(`usage/${month}/phone/${other.local}`, JSON.stringify({ reads: 44 }));
    assert.equal((await call(without, "POST", "/read", { token: other.token, body: readRequest() })).status, 200);
  });
});

test("the operator can try the alert email with the invite code, and nobody else can", async () => {
  const alerts = fakeAlerts();
  const env = { ...newEnv(), ALERTS: alerts, ALERT_TO: OPERATOR_ADDRESS };
  const guess = await call(env, "POST", "/alert-test", { body: { invite: "guess" } });
  assert.equal(guess.status, 403);
  assert.equal(alerts.sent.length, 0);
  const ok = await call(env, "POST", "/alert-test", { body: { invite: INVITE } });
  assert.equal(ok.status, 200);
  assert.deepEqual(await ok.json(), { sent: true });
  assert.equal(alerts.sent.length, 1);
  assert.equal(alerts.sent[0].to, OPERATOR_ADDRESS);

  // What Cloudflare said is passed back, so that the set-up can be put right.
  const refused = await call({ ...env, ALERTS: fakeAlerts("E_SENDER_DOMAIN_NOT_CONFIGURED") }, "POST", "/alert-test", { body: { invite: INVITE } });
  assert.equal(refused.status, 502);
  assert.deepEqual(await refused.json(), { error: "alert_failed", kind: "E_SENDER_DOMAIN_NOT_CONFIGURED" });
  const none = await call(newEnv(), "POST", "/alert-test", { body: { invite: INVITE } });
  assert.deepEqual(await none.json(), { error: "alert_failed", kind: "alerts_not_configured" });
});

test("attempts to register are slowed down for one network address at a time", async () => {
  const counts = new Map();
  const limiter = { async limit({ key }) { counts.set(key, (counts.get(key) ?? 0) + 1); return { success: counts.get(key) <= 5 }; } };
  const env = { ...newEnv(), REGISTER_LIMITER: limiter };
  const phone = await newPhone();
  const attempt = (ip, invite) => worker.fetch(new Request(`https://api.${DOMAIN}/register`, {
    method: "POST",
    headers: { "content-type": "application/json", "cf-connecting-ip": ip },
    body: JSON.stringify({ invite, name: "x", publicKey: b64(phone.publicKey) }),
  }), env);
  for (let i = 0; i < 5; i++) assert.equal((await attempt("203.0.113.7", "guess")).status, 403);
  const sixth = await attempt("203.0.113.7", INVITE);
  assert.equal(sixth.status, 429, "even the right code waits once the attempts are used up");
  assert.equal((await sixth.json()).error, "too_many_attempts");
  assert.equal((await attempt("203.0.113.8", INVITE)).status, 201, "another network address is not held back");
});

// ---------------------------------------------------------------------------------------------
// The privacy page (GET /privacy)
// ---------------------------------------------------------------------------------------------

function get(env, url) {
  return worker.fetch(new Request(url), env);
}

test("the privacy page is public, on the bare domain and on the phone's, and reads nothing from storage", async () => {
  const env = newEnv();
  for (const host of [DOMAIN, `api.${DOMAIN}`]) {
    const reply = await get(env, `https://${host}/privacy`);
    assert.equal(reply.status, 200);
    assert.match(reply.headers.get("content-type"), /^text\/html/);
    assert.match(reply.headers.get("content-security-policy"), /default-src 'none'/, "the page can load nothing from elsewhere");
    assert.match(await reply.text(), /<h1>Receipt Valet: privacy<\/h1>/);
  }
  assert.equal(env.BUCKET.store.size, 0);

  const home = await get(env, `https://${DOMAIN}/`);
  assert.equal(home.status, 302);
  assert.equal(home.headers.get("location"), "/privacy");
  assert.equal((await get(env, `https://api.${DOMAIN}/`)).status, 404, "the phone's host has no front page");
  assert.equal((await call(env, "POST", "/privacy")).status, 404, "the page is only read");
});

test("the privacy page names the operator, what is stored, how long, and who else receives a receipt", () => {
  const page = privacyPage("");
  assert.equal(OPERATOR, "K Dean Olsen MD");
  for (const words of [
    OPERATOR, CONTACT, `Effective ${PRIVACY_EFFECTIVE}`,
    "a public encryption key", "the name you typed", "after 7 days", "keeps no logs",          // the address and its mail
    "Anthropic", "a picture of the receipt", "within 30 days", "enforce its usage policy",     // Claude
    "counts how many receipts each address has had read", "deleted after the month ends",       // what /read keeps
    "sends the operator an email with that address, its count and the month's totals",          // the alerts (Dec 27, 2026)
    "contains nothing from a receipt", "stays in the operator's mailbox",
    "loads the pictures in that email", "Cloudflare", "not directed at children",
    "no accounts, no advertising, no analytics and no tracking",
  ]) {
    assert.ok(page.includes(words), words);
  }
  // What the page says about storage is what the code does.
  assert.equal(RETENTION_MS, 7 * 24 * 60 * 60 * 1000);

  // The link to the published code appears only when there is an https address to link to.
  assert.ok(!page.includes("published"));
  const linked = privacyPage("https://github.com/example/receiptvalet-relay");
  assert.ok(linked.includes('<a href="https://github.com/example/receiptvalet-relay">'));
  assert.ok(!privacyPage('javascript:alert(1)').includes("published"));
  assert.ok(!privacyPage('https://x.example/"><script>').includes("<script>"));
});

// ---------------------------------------------------------------------------------------------
// The setup video (GET /setup-video, /setup-video.mp4, /setup-video.vtt)
// ---------------------------------------------------------------------------------------------

function fetchWith(env, url, headers = {}) {
  return worker.fetch(new Request(url, { headers }), env);
}

test("the setup video's page says so while there is no video, and shows it with its captions once there is", async () => {
  const env = newEnv();
  const empty = await fetchWith(env, `https://${DOMAIN}/setup-video`);
  assert.equal(empty.status, 200);
  assert.match(empty.headers.get("content-type"), /^text\/html/);
  assert.equal(empty.headers.get("content-security-policy"), "default-src 'none'; style-src 'unsafe-inline'; media-src 'self'");
  const emptyText = await empty.text();
  assert.match(emptyText, /not available yet/);
  assert.ok(!emptyText.includes("<video"));
  assert.equal((await fetchWith(env, `https://${DOMAIN}/setup-video.mp4`)).status, 404, "no video, no file");

  await env.BUCKET.put(VIDEO_KEY, new Uint8Array(100));
  const withVideo = await (await fetchWith(env, `https://${DOMAIN}/setup-video`)).text();
  assert.match(withVideo, /<video controls playsinline preload="metadata" src="\/setup-video\.mp4">/);
  assert.ok(!withVideo.includes("<track"), "no captions file, no captions");
  assert.ok(!withVideo.includes("<script"), "the page runs nothing");

  await env.BUCKET.put(CAPTIONS_KEY, "WEBVTT\n");
  const withCaptions = await (await fetchWith(env, `https://api.${DOMAIN}/setup-video`)).text();
  assert.match(withCaptions, /<track kind="captions" srclang="en" label="English" src="\/setup-video\.vtt" default>/);
  assert.equal(setupVideoPage({ hasVideo: false, hasCaptions: true }).includes("<track"), false, "captions belong to a video");
  assert.equal((await call(env, "POST", "/setup-video")).status, 404, "the page is only read");
});

test("the setup video is given whole or in the piece a phone asks for, and nothing else in the bucket is", async () => {
  const env = newEnv();
  const video = new Uint8Array(1000).map((_, i) => i % 251);
  await env.BUCKET.put(VIDEO_KEY, video);
  await env.BUCKET.put(CAPTIONS_KEY, "WEBVTT\n\n00:00.000 --> 00:02.000\nWelcome\n");

  const whole = await fetchWith(env, `https://${DOMAIN}/setup-video.mp4`);
  assert.equal(whole.status, 200);
  assert.equal(whole.headers.get("content-type"), "video/mp4");
  assert.equal(whole.headers.get("accept-ranges"), "bytes");
  assert.equal(whole.headers.get("content-length"), "1000");
  assert.deepEqual(new Uint8Array(await whole.arrayBuffer()), video);

  // What an iPhone asks first: the first two bytes.
  const first = await fetchWith(env, `https://${DOMAIN}/setup-video.mp4`, { range: "bytes=0-1" });
  assert.equal(first.status, 206);
  assert.equal(first.headers.get("content-range"), "bytes 0-1/1000");
  assert.equal(first.headers.get("content-length"), "2");
  assert.deepEqual(new Uint8Array(await first.arrayBuffer()), video.slice(0, 2));

  const tail = await fetchWith(env, `https://${DOMAIN}/setup-video.mp4`, { range: "bytes=900-" });
  assert.equal(tail.status, 206);
  assert.equal(tail.headers.get("content-range"), "bytes 900-999/1000");
  assert.deepEqual(new Uint8Array(await tail.arrayBuffer()), video.slice(900));

  assert.equal((await fetchWith(env, `https://${DOMAIN}/setup-video.mp4`, { range: "bytes=5000-" })).status, 416);

  const captions = await fetchWith(env, `https://${DOMAIN}/setup-video.vtt`);
  assert.match(captions.headers.get("content-type"), /^text\/vtt/);
  assert.match(await captions.text(), /^WEBVTT/);

  // Only the two fixed files: a registration or waiting mail cannot be read by its path.
  const phone = await newPhone();
  assert.equal((await register(env, phone)).status, 201);
  const regKey = [...env.BUCKET.store.keys()].find((k) => k.startsWith("reg/"));
  for (const path of [`/${regKey}`, `/public/setup-video.mp4`, `/setup-video.mp4/../${regKey}`, "/usage"]) {
    const reply = await fetchWith(env, `https://${DOMAIN}${path}`);
    assert.ok(reply.status === 404 || reply.status === 401, path);
  }
});
