/**
 * ═══════════════════════════════════════════════════════════════════════════
 *  CHALAWA CROSS-PACKAGE INTEGRATION TEST
 *  Tests ALL encryption modes between chalawa-node (backend) and
 *  chalawa-web (frontend — runs under Node.js 18+ which provides Web Crypto)
 * ═══════════════════════════════════════════════════════════════════════════
 *
 * Run: npm test
 *       OR: npx ts-node --project tsconfig.json cross-test.ts
 *
 * Coverage:
 *   [A] chalawa-node   → password encrypt/decrypt (self)
 *   [B] chalawa-web    → password encrypt/decrypt (self)
 *   [C] chalawa-node encrypts → chalawa-web decrypts  (CROSS password)
 *   [D] chalawa-web  encrypts → chalawa-node decrypts (CROSS password)
 *   [E] chalawa-node   → ECDH keygen + DH encrypt/decrypt (self)
 *   [F] chalawa-web    → ECDH keygen + DH encrypt/decrypt (self)
 *   [G] CROSS ECDH: node keys + web keys → shared secret → node encrypts, web decrypts
 *   [H] CROSS ECDH: node keys + web keys → shared secret → web  encrypts, node decrypts
 *   [I] CROSS ECDH + password enhancement
 *   [J] Error handling: wrong password, tampered ciphertext, bad key format
 */

// ── Polyfill check ────────────────────────────────────────────────────────────
// Node.js 18+ exposes globalThis.crypto (Web Crypto). Verify before running.
const nodeMajor = parseInt(process.version.split(".")[0].slice(1), 10);
if (nodeMajor < 18) {
  console.error(`\n❌ Node.js 18+ required for Web Crypto API (you have ${process.version})\n`);
  process.exit(1);
}

// ── Imports from both package sources ─────────────────────────────────────────
import * as NODE from "../chalawa-node/src/index";
import * as WEB  from "../chalawa-web/src/index";

// ── Test helpers ───────────────────────────────────────────────────────────────
let passed = 0;
let failed = 0;

function pass(label: string, detail?: string) {
  passed++;
  console.log(`  ✅  ${label}${detail ? ` — ${detail}` : ""}`);
}

function fail(label: string, err: unknown) {
  failed++;
  const msg = err instanceof Error ? err.message : String(err);
  console.error(`  ❌  ${label}: ${msg}`);
}

function section(title: string) {
  console.log(`\n┌─ ${title}`);
}

function deepEqual(a: unknown, b: unknown): boolean {
  return JSON.stringify(a) === JSON.stringify(b);
}

// ═════════════════════════════════════════════════════════════════════════════
async function runAll() {
  console.log("\n╔════════════════════════════════════════════════════════════╗");
  console.log("║   CHALAWA CROSS-PACKAGE INTEGRATION TEST                  ║");
  console.log("║   chalawa-node (Node.js crypto) ↔ chalawa-web (Web Crypto)║");
  console.log("╚════════════════════════════════════════════════════════════╝");

  const SAMPLE_PAYLOAD = {
    userId: 42,
    role: "admin",
    creditCard: "4532-xxxx-xxxx-9012",
    nested: { token: "eyJhbGciOiJIUzI1NiJ9", ts: 1716800000 },
  };

  // ─────────────────────────────────────────────────────────────────────────
  section("[A] chalawa-node — password-based self round-trip");
  try {
    const pw = "node-password-test";
    const enc = NODE.encrypt({ plainText: JSON.stringify(SAMPLE_PAYLOAD), password: pw });
    const dec = NODE.decrypt({ encryptedText: enc, password: pw });
    if (!deepEqual(dec, SAMPLE_PAYLOAD)) throw new Error("Payload mismatch");
    pass("node.encrypt → node.decrypt", `wire: "${enc.substring(0, 30)}..."`);
  } catch (e) { fail("[A] node password self round-trip", e); }

  // ─────────────────────────────────────────────────────────────────────────
  section("[B] chalawa-web — password-based self round-trip");
  try {
    const pw = "web-password-test";
    const enc = await WEB.encrypt({ plainText: JSON.stringify(SAMPLE_PAYLOAD), password: pw });
    const dec = await WEB.decrypt({ encryptedText: enc, password: pw });
    if (!deepEqual(dec, SAMPLE_PAYLOAD)) throw new Error("Payload mismatch");
    pass("web.encrypt → web.decrypt", `wire: "${enc.substring(0, 30)}..."`);
  } catch (e) { fail("[B] web password self round-trip", e); }

  // ─────────────────────────────────────────────────────────────────────────
  section("[C] CROSS — chalawa-node encrypts → chalawa-web decrypts (password)");
  try {
    const pw = "shared-cross-password";
    const enc = NODE.encrypt({ plainText: JSON.stringify(SAMPLE_PAYLOAD), password: pw });
    const dec = await WEB.decrypt({ encryptedText: enc, password: pw });
    if (!deepEqual(dec, SAMPLE_PAYLOAD)) throw new Error("Payload mismatch");
    pass("node.encrypt → web.decrypt ✓");
  } catch (e) { fail("[C] node→web password cross", e); }

  // ─────────────────────────────────────────────────────────────────────────
  section("[D] CROSS — chalawa-web encrypts → chalawa-node decrypts (password)");
  try {
    const pw = "shared-cross-password";
    const enc = await WEB.encrypt({ plainText: JSON.stringify(SAMPLE_PAYLOAD), password: pw });
    const dec = NODE.decrypt({ encryptedText: enc, password: pw });
    if (!deepEqual(dec, SAMPLE_PAYLOAD)) throw new Error("Payload mismatch");
    pass("web.encrypt → node.decrypt ✓");
  } catch (e) { fail("[D] web→node password cross", e); }

  // ─────────────────────────────────────────────────────────────────────────
  section("[E] chalawa-node — ECDH self round-trip");
  try {
    const serverKeys = NODE.generateDHKeyPair();
    const clientKeys = NODE.generateDHKeyPair();

    const serverSecret = NODE.computeSharedSecret({
      privateKey: serverKeys.privateKey,
      otherPublicKey: clientKeys.publicKey,
    });
    const clientSecret = NODE.computeSharedSecret({
      privateKey: clientKeys.privateKey,
      otherPublicKey: serverKeys.publicKey,
    });

    if (serverSecret !== clientSecret) throw new Error("Secrets differ");

    const enc = NODE.dhEncrypt({ plainText: JSON.stringify(SAMPLE_PAYLOAD), sharedSecret: serverSecret });
    const dec = NODE.dhDecrypt({ encryptedText: enc, sharedSecret: clientSecret });

    if (!deepEqual(dec, SAMPLE_PAYLOAD)) throw new Error("Payload mismatch");
    pass("node ECDH keygen → computeSecret → dhEncrypt → dhDecrypt ✓",
      `secret: ${serverSecret.substring(0, 16)}...`);
  } catch (e) { fail("[E] node ECDH self round-trip", e); }

  // ─────────────────────────────────────────────────────────────────────────
  section("[F] chalawa-web — ECDH self round-trip");
  try {
    const serverKeys = await WEB.generateDHKeyPair();
    const clientKeys = await WEB.generateDHKeyPair();

    const serverSecret = await WEB.computeSharedSecret({
      privateKey: serverKeys.privateKey,
      otherPublicKey: clientKeys.publicKey,
    });
    const clientSecret = await WEB.computeSharedSecret({
      privateKey: clientKeys.privateKey,
      otherPublicKey: serverKeys.publicKey,
    });

    if (serverSecret !== clientSecret) throw new Error("Secrets differ");

    const enc = await WEB.dhEncrypt({ plainText: JSON.stringify(SAMPLE_PAYLOAD), sharedSecret: serverSecret });
    const dec = await WEB.dhDecrypt({ encryptedText: enc, sharedSecret: clientSecret });

    if (!deepEqual(dec, SAMPLE_PAYLOAD)) throw new Error("Payload mismatch");
    pass("web ECDH keygen → computeSecret → dhEncrypt → dhDecrypt ✓",
      `secret: ${serverSecret.substring(0, 16)}...`);
  } catch (e) { fail("[F] web ECDH self round-trip", e); }

  // ─────────────────────────────────────────────────────────────────────────
  section("[G] CROSS ECDH — node generates server keys, web generates client keys");
  section("     → node encrypts → web decrypts");
  try {
    // Backend: generate server key pair
    const nodeServerKeys = NODE.generateDHKeyPair();

    // Frontend: generate client key pair
    const webClientKeys = await WEB.generateDHKeyPair();

    // Backend computes shared secret using web's public key
    const nodeSharedSecret = NODE.computeSharedSecret({
      privateKey: nodeServerKeys.privateKey,
      otherPublicKey: webClientKeys.publicKey,
    });

    // Frontend computes shared secret using node's public key
    const webSharedSecret = await WEB.computeSharedSecret({
      privateKey: webClientKeys.privateKey,
      otherPublicKey: nodeServerKeys.publicKey,
    });

    if (nodeSharedSecret !== webSharedSecret) {
      throw new Error(
        `Cross shared secrets differ:\n    node: ${nodeSharedSecret}\n    web : ${webSharedSecret}`
      );
    }
    pass("CROSS ECDH shared secrets match ✓", `${nodeSharedSecret.substring(0, 16)}...`);

    // Backend encrypts → Frontend decrypts
    const encByNode = NODE.dhEncrypt({
      plainText: JSON.stringify(SAMPLE_PAYLOAD),
      sharedSecret: nodeSharedSecret,
    });
    const decByWeb = await WEB.dhDecrypt({
      encryptedText: encByNode,
      sharedSecret: webSharedSecret,
    });
    if (!deepEqual(decByWeb, SAMPLE_PAYLOAD)) throw new Error("Payload mismatch after web.dhDecrypt");
    pass("node.dhEncrypt → web.dhDecrypt ✓");
  } catch (e) { fail("[G] CROSS node-encrypt web-decrypt", e); }

  // ─────────────────────────────────────────────────────────────────────────
  section("[H] CROSS ECDH — web generates client keys, node generates server keys");
  section("     → web encrypts → node decrypts");
  try {
    const webClientKeys = await WEB.generateDHKeyPair();
    const nodeServerKeys = NODE.generateDHKeyPair();

    const webSharedSecret = await WEB.computeSharedSecret({
      privateKey: webClientKeys.privateKey,
      otherPublicKey: nodeServerKeys.publicKey,
    });
    const nodeSharedSecret = NODE.computeSharedSecret({
      privateKey: nodeServerKeys.privateKey,
      otherPublicKey: webClientKeys.publicKey,
    });

    if (webSharedSecret !== nodeSharedSecret) {
      throw new Error(`Cross secrets differ:\n    web : ${webSharedSecret}\n    node: ${nodeSharedSecret}`);
    }

    // Frontend encrypts → Backend decrypts
    const encByWeb = await WEB.dhEncrypt({
      plainText: JSON.stringify(SAMPLE_PAYLOAD),
      sharedSecret: webSharedSecret,
    });
    const decByNode = NODE.dhDecrypt({
      encryptedText: encByWeb,
      sharedSecret: nodeSharedSecret,
    });
    if (!deepEqual(decByNode, SAMPLE_PAYLOAD)) throw new Error("Payload mismatch after node.dhDecrypt");
    pass("web.dhEncrypt → node.dhDecrypt ✓");
  } catch (e) { fail("[H] CROSS web-encrypt node-decrypt", e); }

  // ─────────────────────────────────────────────────────────────────────────
  section("[I] CROSS ECDH + password enhancement");
  try {
    const sharedPassword = "extra-entropy-layer";

    const webKeys = await WEB.generateDHKeyPair({ password: sharedPassword });
    const nodeKeys = NODE.generateDHKeyPair({ password: sharedPassword });

    const webSecret = await WEB.computeSharedSecret({
      privateKey: webKeys.privateKey,
      otherPublicKey: nodeKeys.publicKey,
      password: sharedPassword,
    });
    const nodeSecret = NODE.computeSharedSecret({
      privateKey: nodeKeys.privateKey,
      otherPublicKey: webKeys.publicKey,
      password: sharedPassword,
    });

    if (webSecret !== nodeSecret) {
      throw new Error(`Password-enhanced secrets differ:\n    web : ${webSecret}\n    node: ${nodeSecret}`);
    }
    pass("Password-enhanced cross secrets match ✓", `${webSecret.substring(0, 16)}...`);

    // Both directions
    const encW = await WEB.dhEncrypt({ plainText: JSON.stringify({ secure: true, lvl: 2 }), sharedSecret: webSecret });
    const decN = NODE.dhDecrypt({ encryptedText: encW, sharedSecret: nodeSecret });
    if (!decN.secure) throw new Error("web→node password-enhanced mismatch");

    const encN = NODE.dhEncrypt({ plainText: JSON.stringify({ secure: true, lvl: 2 }), sharedSecret: nodeSecret });
    const decW = await WEB.dhDecrypt({ encryptedText: encN, sharedSecret: webSecret });
    if (!decW.secure) throw new Error("node→web password-enhanced mismatch");

    pass("ECDH + password: web.dhEncrypt → node.dhDecrypt ✓");
    pass("ECDH + password: node.dhEncrypt → web.dhDecrypt ✓");
  } catch (e) { fail("[I] CROSS ECDH + password", e); }

  // ─────────────────────────────────────────────────────────────────────────
  section("[J] Error handling");

  // J1: wrong password on node
  try {
    const enc = NODE.encrypt({ plainText: JSON.stringify({ x: 1 }), password: "correct" });
    let threw = false;
    try { NODE.decrypt({ encryptedText: enc, password: "wrong" }); } catch { threw = true; }
    if (!threw) throw new Error("Expected throw");
    pass("node: wrong password correctly rejected ✓");
  } catch (e) { fail("[J1] node wrong password", e); }

  // J2: wrong password on web
  try {
    const enc = await WEB.encrypt({ plainText: JSON.stringify({ x: 1 }), password: "correct" });
    let threw = false;
    try { await WEB.decrypt({ encryptedText: enc, password: "wrong" }); } catch { threw = true; }
    if (!threw) throw new Error("Expected throw");
    pass("web: wrong password correctly rejected ✓");
  } catch (e) { fail("[J2] web wrong password", e); }

  // J3: node encrypts, web tries wrong password
  try {
    const enc = NODE.encrypt({ plainText: JSON.stringify({ x: 1 }), password: "correct" });
    let threw = false;
    try { await WEB.decrypt({ encryptedText: enc, password: "wrong" }); } catch { threw = true; }
    if (!threw) throw new Error("Expected throw");
    pass("cross: node.encrypt + web.decrypt(wrong pw) correctly rejected ✓");
  } catch (e) { fail("[J3] cross wrong password", e); }

  // J4: tampered ciphertext rejected
  try {
    const pw = "tamper-test";
    const enc = NODE.encrypt({ plainText: JSON.stringify({ x: 1 }), password: pw });
    const tampered = "AAAAAAAAAA" + enc.slice(10);
    let threw = false;
    try { NODE.decrypt({ encryptedText: tampered, password: pw }); } catch { threw = true; }
    if (!threw) throw new Error("Expected throw");
    pass("tampered ciphertext correctly rejected ✓");
  } catch (e) { fail("[J4] tampered ciphertext", e); }

  // J5: invalid wire format
  try {
    let threw = false;
    try { NODE.dhDecrypt({ encryptedText: "only:two", sharedSecret: "aabb" }); } catch { threw = true; }
    if (!threw) throw new Error("Expected throw");
    pass("invalid wire format correctly rejected ✓");
  } catch (e) { fail("[J5] invalid wire format", e); }

  // J6: validatePublicKey
  try {
    const keys = NODE.generateDHKeyPair();
    if (!NODE.validatePublicKey(keys.publicKey)) throw new Error("Valid key failed validation");
    if (NODE.validatePublicKey("DEADBEEF")) throw new Error("Invalid key passed validation");
    pass("validatePublicKey: valid=true, invalid=false ✓");
  } catch (e) { fail("[J6] validatePublicKey", e); }

  // J7: web validatePublicKey
  try {
    const keys = await WEB.generateDHKeyPair();
    if (!WEB.validatePublicKey(keys.publicKey)) throw new Error("Valid key failed validation");
    if (WEB.validatePublicKey("DEADBEEF")) throw new Error("Invalid key passed validation");
    pass("web.validatePublicKey: valid=true, invalid=false ✓");
  } catch (e) { fail("[J7] web validatePublicKey", e); }

  // ─────────────────────────────────────────────────────────────────────────
  console.log("\n╔════════════════════════════════════════════════════════════╗");
  console.log(`║  Results: ${passed} passed, ${failed} failed${" ".repeat(45 - String(passed).length - String(failed).length)}║`);
  if (failed === 0) {
    console.log("║  🎉  ALL TESTS PASSED — packages are fully interoperable! ║");
  } else {
    console.log("║  ⚠️   SOME TESTS FAILED — see errors above                ║");
  }
  console.log("╚════════════════════════════════════════════════════════════╝\n");

  if (failed > 0) process.exitCode = 1;
}

runAll().catch((err) => {
  console.error("\n💥 Unexpected fatal error:", err);
  process.exit(1);
});
