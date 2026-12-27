// receiptvalet.email relay — Cloudflare Worker.
//
// What it does
//   1. A phone registers a PUBLIC key and gets a private receipts address (POST /register).
//   2. Mail sent to that address arrives in `email()`. The whole message is encrypted to the
//      address's public key and only the ciphertext is stored.
//   3. The phone lists, downloads and deletes its ciphertexts (GET/DELETE /inbox…), and decrypts
//      them with the private key, which never leaves the phone.
//   4. A registered phone can have a receipt read by Claude (POST /read). The phone builds the
//      request; the Worker fixes the model, its effort and the length of the answer, adds the operator's
//      Anthropic key, passes Anthropic's answer back, and counts what the read cost.
//   5. Anyone can read the privacy page (GET /privacy; its words are in privacy.js) and watch
//      the setup video (GET /setup-video; setupvideo.js), a file the operator put in the bucket.
//   6. The operator is told by email when one address has had many reads in a month, or when the
//      month's budget for Claude is running out (see "Alerts"). The email holds an address and
//      counts, and nothing of a receipt.
//
// What it must never do
//   - Store a readable email or receipt, or any part of one (sender, subject, body, picture).
//   - Log anything about a message or a read. There is no console call in this file; a test checks that.
//
// Storage: one R2 bucket (R2 is strongly consistent, so "register, then send a test" works at once).
//   reg/addr/<local>         JSON { publicKey, tokenHash, createdAt }
//   reg/token/<tokenHash>    the local part that token belongs to
//   mail/<local>/<id>        encapsulated key (65 bytes) followed by the ciphertext
//   usage/<YYYY-MM>/total    JSON { microdollars, reads }: what Claude's reads cost that month (UTC)
//   usage/<YYYY-MM>/phone/<local>   JSON { reads }: one address's reads that month; deleted when the month is over
//
// Settings (wrangler.toml / dashboard): BUCKET (R2 binding), DOMAIN (text), INVITE_CODE (secret),
// ANTHROPIC_API_KEY (secret; without it /read answers "claude_not_configured"),
// REGISTER_LIMITER (rate-limit binding for /register), SOURCE_URL (text: where this code is
// published; the privacy page links to it).

import { Aes256Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from "@hpke/core";
import { privacyPage } from "./privacy.js";
import { CAPTIONS_KEY, CAPTIONS_PATH, VIDEO_KEY, VIDEO_PATH, setupVideoPage } from "./setupvideo.js";

/** Bytes. Cloudflare's own ceiling is 25 MiB; ours is lower because the message and its ciphertext
 *  are both held in the Worker's 128 MB of memory while it is encrypted. */
export const MAX_MESSAGE_BYTES = 15 * 1024 * 1024;
/** Uncollected mail is deleted after this long. */
export const RETENTION_MS = 7 * 24 * 60 * 60 * 1000;
/** Bound into every ciphertext. The phone must use the same bytes (RelayCrypto.info in the app). */
export const HPKE_INFO = new TextEncoder().encode("receiptvalet.email relay v1");
/** An uncompressed P-256 public key: 0x04, X (32 bytes), Y (32 bytes). Also the size of the
 *  encapsulated key at the front of every stored message. */
export const PUBLIC_KEY_BYTES = 65;

// Claude through the relay (decided with Dean, Nov 21, 2026).
/** The model every read uses, whatever the phone asked for. */
export const CLAUDE_MODEL = "claude-sonnet-5-6";
/** How hard the model thinks before it answers. Sonnet 5.6 always thinks (Sonnet 5.5 did not for
 *  these requests), the thinking is billed as output, and "low" is the least there is: a receipt
 *  is a simple read. Set here, whatever the phone asked for. (Dec 26, 2026) */
export const CLAUDE_EFFORT = "low";
/** The longest answer a read may get, whatever the phone asked for. The thinking counts toward
 *  it, so it must leave room for the thinking AND the values, or the answer stops before the
 *  values. It was 600 for Sonnet 5.5, which did not think. A ceiling, not a cost: a read is
 *  charged what it used. First value for Sonnet 5.6, to be set from measured reads. */
export const CLAUDE_MAX_TOKENS = 4000;
/** Bytes of request the phone may send (a 1600-pixel picture in base64 is under 1 MB). */
export const MAX_READ_BYTES = 3 * 1024 * 1024;
/** $2 a month for all phones together, in millionths of a dollar. */
export const MONTHLY_CAP_MICRODOLLARS = 2_000_000;
/** Reads a month for one address. */
export const READS_PER_PHONE = 60;
/** $2 per million input tokens and $10 per million output tokens (Sonnet 5.6, the same as
 *  Sonnet 5.5; Anthropic's model page read Dec 26, 2026; check it again when the model changes).
 *  In millionths of a dollar per token. */
export const INPUT_MICRODOLLARS_PER_TOKEN = 2;
export const OUTPUT_MICRODOLLARS_PER_TOKEN = 10;
/** Charged when an answer arrives without its token counts, so that such reads are not free. */
export const UNCOUNTED_READ_MICRODOLLARS = 15_000;
/** The operator gets an email when one address reaches each of these numbers of reads in a month
 *  (Dean, Dec 27, 2026: "some sort of alarm system that would let me know if anyone is using that much"). */
export const PHONE_ALERT_READS = [45, READS_PER_PHONE];
/** ... and when the month's cost for all addresses together passes each of these shares of the cap. */
export const BUDGET_ALERT_PERCENTS = [50, 80, 100];
const ANTHROPIC_URL = "https://api.anthropic.com/v1/messages";
const ANTHROPIC_VERSION = "2023-06-01";

// HPKE (RFC 9180), base mode: DHKEM(P-256, HKDF-SHA256), HKDF-SHA256, AES-256-GCM.
// CryptoKit calls this suite `.P256_SHA256_AES_GCM_256`.
const suite = new CipherSuite({
  kem: new DhkemP256HkdfSha256(),
  kdf: new HkdfSha256(),
  aead: new Aes256Gcm(),
});

// No 0/O, 1/l/i: an address may be read aloud or typed.
const ADDRESS_ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789";

// ---------------------------------------------------------------------------------------------
// Encryption
// ---------------------------------------------------------------------------------------------

/**
 * Encrypts `plaintext` so that only the holder of the private key can read it.
 * The address is authenticated with the ciphertext (a message cannot be replayed to another address).
 * @param {Uint8Array} publicKeyBytes 65-byte uncompressed P-256 key
 * @param {string} local the address's local part, e.g. "olsen-k4m2xq"
 * @param {Uint8Array} plaintext
 * @returns {Promise<Uint8Array>} encapsulated key (65 bytes) || ciphertext
 */
export async function seal(publicKeyBytes, local, plaintext) {
  const recipientPublicKey = await suite.kem.deserializePublicKey(toArrayBuffer(publicKeyBytes));
  const sender = await suite.createSenderContext({ recipientPublicKey, info: HPKE_INFO });
  const ciphertext = new Uint8Array(await sender.seal(toArrayBuffer(plaintext), new TextEncoder().encode(local)));
  const enc = new Uint8Array(sender.enc);
  const out = new Uint8Array(enc.length + ciphertext.length);
  out.set(enc, 0);
  out.set(ciphertext, enc.length);
  return out;
}

// ---------------------------------------------------------------------------------------------
// Small helpers
// ---------------------------------------------------------------------------------------------

function toArrayBuffer(bytes) {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength);
}

export function base64Decode(text) {
  const binary = atob(text);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function hex(bytes) {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

async function sha256Hex(text) {
  return hex(new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode(text))));
}

/** Compares two strings without stopping at the first difference (both are hashed first). */
async function sameSecret(a, b) {
  const [ha, hb] = await Promise.all([sha256Hex(a), sha256Hex(b)]);
  let diff = 0;
  for (let i = 0; i < ha.length; i++) diff |= ha.charCodeAt(i) ^ hb.charCodeAt(i);
  return diff === 0;
}

function randomString(length, alphabet) {
  // Rejection sampling, so every character is equally likely.
  const limit = 256 - (256 % alphabet.length);
  let out = "";
  while (out.length < length) {
    for (const byte of crypto.getRandomValues(new Uint8Array(length * 2))) {
      if (byte < limit && out.length < length) out += alphabet[byte % alphabet.length];
    }
  }
  return out;
}

function randomToken() {
  return hex(crypto.getRandomValues(new Uint8Array(32)));
}

/** "Dr. O'Brien-Smith" → "obriensmith"; nothing usable → "receipts". At most 20 characters. */
export function cleanName(name) {
  const cleaned = String(name ?? "").normalize("NFKD").toLowerCase().replace(/[^a-z0-9]/g, "").slice(0, 20);
  return cleaned || "receipts";
}

/** The part before the @ if the address is on our domain and well formed; otherwise null. */
export function localPart(address, domain) {
  const match = /^([a-z0-9]{1,20}-[a-z0-9]{6})@(.+)$/.exec(String(address ?? "").trim().toLowerCase());
  if (!match || match[2] !== String(domain).toLowerCase()) return null;
  return match[1];
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "content-type": "application/json", "cache-control": "no-store" },
  });
}

function fail(status, error) {
  return json({ error }, status);
}

/** When a stored message arrived, read from its key ("mail/<local>/<millis>-<uuid>"). */
function receivedAt(key) {
  return Number(key.slice(key.lastIndexOf("/") + 1).split("-")[0]);
}

async function listAll(bucket, prefix) {
  const objects = [];
  let cursor;
  do {
    const page = await bucket.list({ prefix, cursor });
    objects.push(...page.objects);
    cursor = page.truncated ? page.cursor : undefined;
  } while (cursor);
  return objects;
}

// ---------------------------------------------------------------------------------------------
// Registration records
// ---------------------------------------------------------------------------------------------

async function registrationFor(env, local) {
  const object = await env.BUCKET.get(`reg/addr/${local}`);
  return object ? JSON.parse(await object.text()) : null;
}

/** The local part the request's token belongs to, or null. The token itself is never stored. */
async function authenticate(request, env) {
  const header = request.headers.get("authorization") ?? "";
  if (!header.startsWith("Bearer ")) return null;
  const object = await env.BUCKET.get(`reg/token/${await sha256Hex(header.slice(7))}`);
  return object ? await object.text() : null;
}

// ---------------------------------------------------------------------------------------------
// HTTP: the phone's side
// ---------------------------------------------------------------------------------------------

async function register(request, env) {
  // The invite code is the only thing between a stranger and an address (and Claude reads on the
  // operator's key), so guesses are slowed down: a few attempts a minute from one network address.
  if (env.REGISTER_LIMITER) {
    const { success } = await env.REGISTER_LIMITER.limit({ key: request.headers.get("cf-connecting-ip") ?? "unknown" });
    if (!success) return fail(429, "too_many_attempts");
  }
  let body;
  try {
    body = await request.json();
  } catch {
    return fail(400, "bad_request");
  }
  if (!env.INVITE_CODE || !(await sameSecret(String(body.invite ?? ""), env.INVITE_CODE))) {
    return fail(403, "wrong_invite_code");
  }

  let publicKey;
  try {
    publicKey = base64Decode(String(body.publicKey ?? ""));
    if (publicKey.length !== PUBLIC_KEY_BYTES || publicKey[0] !== 4) throw new Error("format");
    await suite.kem.deserializePublicKey(toArrayBuffer(publicKey)); // rejects points not on the curve
  } catch {
    return fail(400, "bad_public_key");
  }

  // A fresh random suffix; try again in the (very unlikely) case it is taken.
  const name = cleanName(body.name);
  let local;
  for (let attempt = 0; attempt < 5; attempt++) {
    const candidate = `${name}-${randomString(6, ADDRESS_ALPHABET)}`;
    if (!(await env.BUCKET.head(`reg/addr/${candidate}`))) {
      local = candidate;
      break;
    }
  }
  if (!local) return fail(503, "try_again");

  const token = randomToken();
  const tokenHash = await sha256Hex(token);
  await env.BUCKET.put(
    `reg/addr/${local}`,
    JSON.stringify({ publicKey: String(body.publicKey), tokenHash, createdAt: new Date().toISOString() }),
  );
  await env.BUCKET.put(`reg/token/${tokenHash}`, local);
  // The only time the token is ever sent. The phone keeps it in its Keychain.
  return json({ address: `${local}@${env.DOMAIN}`, token }, 201);
}

async function listInbox(env, local, now) {
  const messages = [];
  for (const object of await listAll(env.BUCKET, `mail/${local}/`)) {
    const at = receivedAt(object.key);
    if (now - at > RETENTION_MS) {
      await env.BUCKET.delete(object.key); // expired: never handed out
      continue;
    }
    messages.push({
      id: object.key.slice(object.key.lastIndexOf("/") + 1),
      size: object.size,
      receivedAt: new Date(at).toISOString(),
    });
  }
  messages.sort((a, b) => a.id.localeCompare(b.id));
  return json({ messages });
}

async function unregister(env, local) {
  const registration = await registrationFor(env, local);
  for (const object of await listAll(env.BUCKET, `mail/${local}/`)) await env.BUCKET.delete(object.key);
  await env.BUCKET.delete(`reg/addr/${local}`);
  if (registration) await env.BUCKET.delete(`reg/token/${registration.tokenHash}`);
  return new Response(null, { status: 204 });
}

// ---------------------------------------------------------------------------------------------
// Claude: reading a receipt for a registered phone
// ---------------------------------------------------------------------------------------------

/**
 * The request the phone built, reduced to what reading a receipt needs; null if it is anything else.
 * Kept: the system text, at most one ordinary tool, and one user message made of text and pictures
 * sent as data. Set here, whatever the phone sent: the model, its effort and the length of the answer.
 * Dropped: everything else (a forced tool choice, streaming, thinking, and so on).
 * Refused: tools that Anthropic runs itself (they have a `type`: web search, code; they cost extra),
 * pictures given as a web address, documents, and more than one message.
 */
export function policedRequest(body) {
  if (!body || typeof body !== "object" || Array.isArray(body)) return null;
  const { system, tools, messages } = body;
  if (system !== undefined && typeof system !== "string") return null;
  if (tools !== undefined) {
    if (!Array.isArray(tools) || tools.length > 1) return null;
    for (const tool of tools) {
      if (!tool || typeof tool !== "object" || "type" in tool) return null;
      if (!tool.input_schema || typeof tool.input_schema !== "object") return null;
    }
  }
  if (!Array.isArray(messages) || messages.length !== 1) return null;
  const message = messages[0];
  if (!message || message.role !== "user" || !Array.isArray(message.content) || message.content.length === 0) return null;
  for (const block of message.content) {
    if (!block || typeof block !== "object") return null;
    if (block.type === "text" && typeof block.text === "string") continue;
    if (block.type === "image" && block.source?.type === "base64") continue;
    return null;
  }
  const out = {
    model: CLAUDE_MODEL,
    max_tokens: CLAUDE_MAX_TOKENS,
    output_config: { effort: CLAUDE_EFFORT },
    messages: [{ role: "user", content: message.content }],
  };
  if (system !== undefined) out.system = system;
  if (tools !== undefined) out.tools = tools;
  return out;
}

/** What one answer cost, in millionths of a dollar, from the token counts Anthropic reports with it. */
export function costMicrodollars(usage) {
  if (!usage || typeof usage !== "object") return UNCOUNTED_READ_MICRODOLLARS;
  const count = (value) => (Number.isFinite(value) && value > 0 ? value : 0);
  const input = count(usage.input_tokens) + count(usage.cache_creation_input_tokens) + count(usage.cache_read_input_tokens);
  return input * INPUT_MICRODOLLARS_PER_TOKEN + count(usage.output_tokens) * OUTPUT_MICRODOLLARS_PER_TOKEN;
}

/** "2026-11" for a time in milliseconds (UTC). */
export function monthOf(now) {
  return new Date(now).toISOString().slice(0, 7);
}

async function counter(env, key) {
  const object = await env.BUCKET.get(key);
  if (!object) return {};
  try {
    const value = JSON.parse(await object.text());
    return value && typeof value === "object" ? value : {};
  } catch {
    return {};
  }
}

const whole = (value) => (Number.isFinite(value) && value > 0 ? Math.floor(value) : 0);

// ---------------------------------------------------------------------------------------------
// Alerts: an email to the operator, with an address and counts and nothing of a receipt
// ---------------------------------------------------------------------------------------------

const dollars = (microdollars) => `$${(microdollars / 1_000_000).toFixed(2)}`;

/**
 * The emails one counted read gives rise to: usually none. A mark is passed when the count was
 * below it before this read and is at or above it after, so each mark is reported once a month
 * (two reads at the very same moment could report one twice).
 * @returns {{subject: string, text: string}[]}
 */
export function alertsFor({ address, month, readsBefore, readsAfter, spentBefore, spentAfter, totalReads }) {
  const alerts = [];
  const state = `Month ${month} (UTC), all addresses together: ${totalReads} reads, ${dollars(spentAfter)} of ${dollars(MONTHLY_CAP_MICRODOLLARS)} used.`;
  const footer = "This email was sent by the receipts service. It holds counts only, and nothing of any receipt.";
  for (const mark of PHONE_ALERT_READS) {
    if (!(readsBefore < mark && readsAfter >= mark)) continue;
    const atLimit = mark >= READS_PER_PHONE;
    alerts.push({
      subject: atLimit
        ? `Receipt Valet: ${address} has used all ${READS_PER_PHONE} Claude reads for the month`
        : `Receipt Valet: ${address} has had ${readsAfter} Claude reads this month`,
      text: [
        `${address} has had ${readsAfter} of its ${READS_PER_PHONE} Claude reads for the month.`,
        atLimit ? "Until the month ends its receipts are read on the phone only." : `You will hear again if it reaches ${READS_PER_PHONE}.`,
        state,
        footer,
      ].join("\n\n"),
    });
  }
  for (const percent of BUDGET_ALERT_PERCENTS) {
    const mark = (MONTHLY_CAP_MICRODOLLARS * percent) / 100;
    if (!(spentBefore < mark && spentAfter >= mark)) continue;
    alerts.push({
      subject: percent >= 100
        ? "Receipt Valet: this month's budget for Claude is used up"
        : `Receipt Valet: ${percent}% of this month's budget for Claude is used`,
      text: [
        state,
        percent >= 100
          ? "Until the month ends every phone reads its receipts alone. To change that, raise MONTHLY_CAP_MICRODOLLARS in the relay and deploy."
          : "When the budget is used up, every phone reads its receipts alone until the month ends.",
        footer,
      ].join("\n\n"),
    });
  }
  return alerts;
}

/** Sends one email to the operator. Answers "" when it went, else the kind of failure. Never throws. */
async function sendAlert(env, alert) {
  if (!env.ALERTS || !env.ALERT_TO) return "alerts_not_configured";
  try {
    await env.ALERTS.send({ from: `alerts@${env.DOMAIN}`, to: env.ALERT_TO, subject: alert.subject, text: alert.text });
    return "";
  } catch (error) {
    return String(error?.code ?? "alert_failed");
  }
}

/** A way for the operator to see that the alert email works: POST /alert-test with the invite code. */
async function alertTest(request, env) {
  if (env.REGISTER_LIMITER) {
    const { success } = await env.REGISTER_LIMITER.limit({ key: request.headers.get("cf-connecting-ip") ?? "unknown" });
    if (!success) return fail(429, "too_many_attempts");
  }
  let body;
  try {
    body = await request.json();
  } catch {
    return fail(400, "bad_request");
  }
  if (!env.INVITE_CODE || !(await sameSecret(String(body?.invite ?? ""), env.INVITE_CODE))) return fail(403, "wrong_invite_code");
  const failure = await sendAlert(env, {
    subject: "Receipt Valet: a test of the alert email",
    text: "This is a test. The receipts service can reach you by email.\n\nIt will write when one address reaches "
      + `${PHONE_ALERT_READS.join(" or ")} Claude reads in a month, and when ${BUDGET_ALERT_PERCENTS.join("%, ")}% of the month's budget is used.`,
  });
  return failure ? json({ error: "alert_failed", kind: failure }, 502) : json({ sent: true });
}

async function readWithClaude(request, env, local, now) {
  if (!env.ANTHROPIC_API_KEY) return fail(503, "claude_not_configured");

  // The receipt is held in memory only, for as long as this request lasts.
  const declared = Number(request.headers.get("content-length") ?? 0);
  if (declared > MAX_READ_BYTES) return fail(413, "too_large");
  const text = await request.text();
  if (text.length > MAX_READ_BYTES) return fail(413, "too_large");
  let outgoing;
  try {
    outgoing = policedRequest(JSON.parse(text));
  } catch {
    outgoing = null;
  }
  if (!outgoing) return fail(400, "bad_request");

  const totalKey = `usage/${monthOf(now)}/total`;
  const phoneKey = `usage/${monthOf(now)}/phone/${local}`;
  if (whole((await counter(env, totalKey)).microdollars) >= MONTHLY_CAP_MICRODOLLARS) return fail(429, "monthly_cap");
  if (whole((await counter(env, phoneKey)).reads) >= READS_PER_PHONE) return fail(429, "phone_limit");

  let answer;
  try {
    const reply = await fetch(ANTHROPIC_URL, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-api-key": env.ANTHROPIC_API_KEY,
        "anthropic-version": ANTHROPIC_VERSION,
      },
      body: JSON.stringify(outgoing),
      signal: AbortSignal.timeout(60_000),
    });
    if (!reply.ok) {
      // Only Anthropic's status and kind of error go back ("overloaded_error", "authentication_error").
      let kind = "";
      try {
        kind = String((await reply.json())?.error?.type ?? "");
      } catch {
        kind = "";
      }
      return json({ error: "claude_failed", status: reply.status, kind }, 502);
    }
    answer = await reply.json();
  } catch {
    return fail(502, "claude_unreachable");
  }

  // Count the read only now that it succeeded. The counters are read again first, so that two
  // reads at the same moment lose as little as possible; they can still overshoot the cap by one
  // read's cost (about a cent). The spend limit on the key's own workspace at Anthropic is the hard stop.
  const total = await counter(env, totalKey);
  const phone = await counter(env, phoneKey);
  const reads = whole(phone.reads) + 1;
  const spent = whole(total.microdollars) + costMicrodollars(answer?.usage);
  await env.BUCKET.put(totalKey, JSON.stringify({ microdollars: spent, reads: whole(total.reads) + 1 }));
  await env.BUCKET.put(phoneKey, JSON.stringify({ reads }));

  // Tell the operator when this read passed a mark. An email that cannot be sent changes nothing
  // for the phone: the read is done and counted.
  for (const alert of alertsFor({
    address: `${local}@${env.DOMAIN}`, month: monthOf(now),
    readsBefore: whole(phone.reads), readsAfter: reads,
    spentBefore: whole(total.microdollars), spentAfter: spent, totalReads: whole(total.reads) + 1,
  })) {
    await sendAlert(env, alert);
  }
  return json({ answer, reads, readsLimit: READS_PER_PHONE });
}

/** The setup video's page (GET /setup-video): public, the same for everyone. It looks only at
 *  whether a video and captions are in the bucket. */
async function videoPage(env) {
  const [video, captions] = await Promise.all([env.BUCKET.head(VIDEO_KEY), env.BUCKET.head(CAPTIONS_KEY)]);
  return new Response(setupVideoPage({ hasVideo: video !== null, hasCaptions: captions !== null }), {
    headers: {
      "content-type": "text/html; charset=utf-8",
      "cache-control": "public, max-age=300",
      "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'; media-src 'self'",
      "x-content-type-options": "nosniff",
    },
  });
}

/** One of the two public files of the setup video, straight from the bucket. A phone asks for a
 *  video in pieces (a Range header) and plays it only when it is answered with 206 and the
 *  piece's place in the whole; R2 reads the piece asked for (its Workers API reference, read
 *  Dec 27, 2026: `range` takes the request's headers, and a missing or malformed Range reads the
 *  whole object). Only these two fixed keys can be read this way: nothing of a receipt. */
async function publicFile(request, env, key, type) {
  let object;
  try {
    object = await env.BUCKET.get(key, { range: request.headers });
  } catch {
    return new Response(null, { status: 416 }); // a piece that is not in the file
  }
  if (object === null) return fail(404, "not_found");
  const headers = new Headers({
    "content-type": type,
    "accept-ranges": "bytes",
    "cache-control": "public, max-age=3600",
    "x-content-type-options": "nosniff",
  });
  if (object.httpEtag) headers.set("etag", object.httpEtag);
  const piece = object.range;
  if (request.headers.has("range") && piece && Number.isInteger(piece.offset) && Number.isInteger(piece.length)) {
    headers.set("content-range", `bytes ${piece.offset}-${piece.offset + piece.length - 1}/${object.size}`);
    headers.set("content-length", String(piece.length));
    return new Response(object.body, { status: 206, headers });
  }
  headers.set("content-length", String(object.size));
  return new Response(object.body, { headers });
}

async function handleRequest(request, env) {
  const { pathname, hostname } = new URL(request.url);
  const method = request.method;

  // The privacy page: public, the same for everyone, nothing read from storage.
  if (pathname === "/privacy" && method === "GET") {
    return new Response(privacyPage(env.SOURCE_URL), {
      headers: {
        "content-type": "text/html; charset=utf-8",
        "cache-control": "public, max-age=3600",
        "content-security-policy": "default-src 'none'; style-src 'unsafe-inline'",
        "x-content-type-options": "nosniff",
      },
    });
  }
  // The setup video: its page, the video and its captions (see setupvideo.js).
  if (pathname === "/setup-video" && method === "GET") return videoPage(env);
  if (pathname === VIDEO_PATH && method === "GET") return publicFile(request, env, VIDEO_KEY, "video/mp4");
  if (pathname === CAPTIONS_PATH && method === "GET") return publicFile(request, env, CAPTIONS_KEY, "text/vtt; charset=utf-8");
  // The bare domain has nothing else to show.
  if (pathname === "/" && method === "GET" && hostname === String(env.DOMAIN).toLowerCase()) {
    return new Response(null, { status: 302, headers: { location: "/privacy" } });
  }

  if (pathname === "/register" && method === "POST") return register(request, env);
  if (pathname === "/alert-test" && method === "POST") return alertTest(request, env);

  if (pathname === "/read" && method === "POST") {
    const local = await authenticate(request, env);
    if (!local) return fail(401, "unauthorized");
    return readWithClaude(request, env, local, Date.now());
  }

  if (pathname === "/inbox" || pathname.startsWith("/inbox/") || pathname === "/registration") {
    const local = await authenticate(request, env);
    if (!local) return fail(401, "unauthorized");

    if (pathname === "/registration" && method === "DELETE") return unregister(env, local);
    if (pathname === "/inbox" && method === "GET") return listInbox(env, local, Date.now());

    const id = pathname.slice("/inbox/".length);
    if (pathname.startsWith("/inbox/") && /^[0-9]+-[0-9a-f-]{36}$/.test(id)) {
      const key = `mail/${local}/${id}`; // always under the caller's own prefix
      if (method === "GET") {
        const object = await env.BUCKET.get(key);
        if (!object || Date.now() - receivedAt(key) > RETENTION_MS) return fail(404, "not_found");
        return new Response(object.body, {
          headers: { "content-type": "application/octet-stream", "cache-control": "no-store" },
        });
      }
      if (method === "DELETE") {
        await env.BUCKET.delete(key);
        return new Response(null, { status: 204 });
      }
    }
  }
  return fail(404, "not_found");
}

// ---------------------------------------------------------------------------------------------
// Mail: the only place a readable message exists, and only in memory
// ---------------------------------------------------------------------------------------------

async function handleEmail(message, env) {
  const local = localPart(message.to, env.DOMAIN);
  const registration = local ? await registrationFor(env, local) : null;
  if (!registration) {
    message.setReject("This receipts address does not exist.");
    return;
  }
  if (message.rawSize > MAX_MESSAGE_BYTES) {
    message.setReject("This email is too large for your receipts address (the limit is 15 MB).");
    return;
  }
  const raw = new Uint8Array(await new Response(message.raw).arrayBuffer());
  const sealed = await seal(base64Decode(registration.publicKey), local, raw);
  await env.BUCKET.put(`mail/${local}/${Date.now()}-${crypto.randomUUID()}`, sealed);
}

/** Daily: delete mail nobody collected within the retention period, and the per-address read
 *  counts of months that are over (the monthly totals stay: they hold no address). */
async function cleanUp(env, now) {
  for (const object of await listAll(env.BUCKET, "mail/")) {
    if (now - receivedAt(object.key) > RETENTION_MS) await env.BUCKET.delete(object.key);
  }
  for (const object of await listAll(env.BUCKET, "usage/")) {
    const [, month, kind] = object.key.split("/");
    if (kind === "phone" && month < monthOf(now)) await env.BUCKET.delete(object.key);
  }
}

export default {
  async fetch(request, env) {
    try {
      return await handleRequest(request, env);
    } catch {
      return fail(500, "server_error"); // deliberately no detail and no log
    }
  },
  async email(message, env) {
    try {
      await handleEmail(message, env);
    } catch {
      // The sender's mail server gets a failure and will report it; nothing was stored.
      message.setReject("Your receipts address could not accept this email. Please try again later.");
    }
  },
  async scheduled(controller, env) {
    await cleanUp(env, Date.now());
  },
};
