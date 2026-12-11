/**
 * Proof of possession on the person key binding (GRYT-2689). The vectors are
 * shared with GrytRS: if one fails, the wire format moved. Do not update a vector.
 */

import assert from "node:assert/strict";

import { ed25519 } from "@noble/curves/ed25519.js";
import { p256 } from "@noble/curves/nist.js";

import {
  asIdentityScope,
  bindingPopMessage,
  deriveDmKeyPair,
  derivePersonKeyPair,
  evaluateMemberKeys,
  evaluatePersonKey,
  getPeerPin,
  jwkThumbprint,
  markPeerCompared,
  PERSON_POP_CONTEXT,
  pinPeerKey,
  pinPersonKey,
  signDmKeyBinding,
  signPersonKeyBinding,
  trustPinnedPersonKeys,
  verifyDmKeyBinding,
  verifyPersonKeyBinding,
} from "../dist/index.js";

const hex = (bytes: Uint8Array) => Buffer.from(bytes).toString("hex");
const SCOPE = asIdentityScope("srv:vectors");
const seed = (n: number) => Uint8Array.from({ length: 32 }, (_, i) => (i * n + n) % 251);

/* ── the vector in the design note, "Wire format (implemented)" ─────────────── */

{
  const identityPublic = p256.getPublicKey(Uint8Array.from({ length: 32 }, (_, i) => i + 1), false);
  const b64 = (bytes: Uint8Array) => Buffer.from(bytes).toString("base64url");
  const thumbprint = jwkThumbprint({ kty: "EC", crv: "P-256", x: b64(identityPublic.slice(1, 33)), y: b64(identityPublic.slice(33)) });
  assert.equal(thumbprint, "6UoWwDCkLjV0J-pQG8c0THxbVhBcpR0AZDift1Yl5DM");

  const person = derivePersonKeyPair(seed(7), SCOPE);
  assert.equal(hex(person.privateKey), "0f2cbe02075f40b0504dd5eae2c3c34f5b3d81d7a8b0deec9110ed11ca14dd85");

  const tail =
    "000b7372763a766563746f72730008757365725f626f622b36556f577744436b4c6a56304a2d7051473863305448786256684263705230415a4469667431596c35444d000000006939ddc0";
  const personMessage = bindingPopMessage(PERSON_POP_CONTEXT, SCOPE, "user_bob", thumbprint, 1765400000);
  assert.equal(hex(personMessage), `677279742d6d6c732d706572736f6e2d706f702d7631${tail}`);

  assert.equal(
    hex(ed25519.sign(personMessage, person.privateKey)),
    "abe6a17e22a57dfbd5bf793415d21a159200a54f3714eb1fe584658a071410a4720b359bac559a38371f85bdd0ea7c2ff12123cd05aae3a43430058f48463400",
  );
}

/* ── the byte layout refuses what it can't encode ─────────────────────────── */

{
  assert.throws(() => bindingPopMessage(PERSON_POP_CONTEXT, SCOPE, "", "t", 1), /empty/);
  assert.throws(() => bindingPopMessage(PERSON_POP_CONTEXT, SCOPE, "u", "t".repeat(256), 1), /too long/);
  assert.throws(() => bindingPopMessage(PERSON_POP_CONTEXT, SCOPE, "u", "t", 1.5), /whole number/);
}

/* ── v2 bindings verify for their member only ─────────────────────────────── */

type PinStore = Parameters<typeof pinPeerKey>[0];
let pins: ReturnType<PinStore["read"]> = {};
const store: PinStore = { read: () => pins, write: (next) => (pins = next) };

async function identity() {
  const pair = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  return { privateKey: pair.privateKey, publicJwk: await crypto.subtle.exportKey("jwk", pair.publicKey) };
}
const bob = await identity();
const mallory = await identity();

const bindings = async ({ who = bob, s = 7, sub = "user_bob" as string | null, personKey = derivePersonKeyPair(seed(s), SCOPE) } = {}) => {
  const dm = deriveDmKeyPair(seed(s), SCOPE);
  const proof = sub === null ? {} : { serverUserId: sub };
  return {
    dm: await signDmKeyBinding({
      dmPublicKey: dm.publicKey,
      scope: SCOPE,
      identityPrivateKey: who.privateKey,
      identityPublicJwk: who.publicJwk,
    }),
    person: await signPersonKeyBinding({
      personPublicKey: personKey.publicKey,
      scope: SCOPE,
      identityPrivateKey: who.privateKey,
      identityPublicJwk: who.publicJwk,
      ...(sub === null ? {} : { ...proof, personPrivateKey: personKey.privateKey }),
    }),
  };
};

{
  const v2 = await bindings();
  assert.equal((await verifyPersonKeyBinding(v2.person, SCOPE, "user_bob")).proven, true);
  assert.equal((await verifyPersonKeyBinding(v2.person, SCOPE)).proven, false, "proven without naming a member");
  await assert.rejects(verifyPersonKeyBinding(v2.person, SCOPE, "user_phantom"), /different member/);

  const legacy = await bindings({ sub: null });
  assert.equal((await verifyPersonKeyBinding(legacy.person, SCOPE, "user_bob")).proven, false);

  const other = derivePersonKeyPair(seed(11), SCOPE);
  await assert.rejects(
    signPersonKeyBinding({ personPublicKey: derivePersonKeyPair(seed(7), SCOPE).publicKey, scope: SCOPE, identityPrivateKey: bob.privateKey, identityPublicJwk: bob.publicJwk, serverUserId: "user_bob", personPrivateKey: other.privateKey }),
    /not the person key/,
  );
}

/* ── the rogue key: Mallory's identity, Bob's person key, a made-up proof ─── */

{
  const bobPerson = derivePersonKeyPair(seed(7), SCOPE);
  // Built by hand: the signer itself refuses a private key that isn't the bound one.
  const [h] = (await bindings({ who: mallory, s: 13, sub: null })).person.split(".");
  const payload = { iss: "gryt:mls-person-key", scope: SCOPE, person: Buffer.from(bobPerson.publicKey).toString("base64url"), iat: 1, sub: "user_mallory", pop: Buffer.alloc(64, 1).toString("base64url") };
  const input = `${h}.${Buffer.from(JSON.stringify(payload)).toString("base64url")}`;
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, mallory.privateKey, new TextEncoder().encode(input)));
  const rogue = `${input}.${Buffer.from(sig).toString("base64url")}`;
  assert.equal((await evaluatePersonKey({ store, scope: SCOPE, memberId: "user_mallory", binding: rogue })).kind, "unusable");
}

/* ── the copy: Bob's v2 bindings on a phantom row pin nothing ─────────────── */

{
  const v2 = await bindings();
  const states = await evaluateMemberKeys({
    store,
    scope: SCOPE,
    ownKey: null,
    members: [{ serverUserId: "user_phantom", dmKeyBinding: v2.dm, personKeyBinding: v2.person }],
    myServerUserId: "me",
  });
  assert.equal(states.user_phantom.personKey.kind, "unusable");
  assert.equal(getPeerPin(store, SCOPE, "user_phantom")?.personPublicKey, undefined, "a copied binding was pinned");
  pins = {};
}

/* ── in-place upgrade keeps the comparison, then a downgrade is refused ───── */

{
  const run = (memberId: string, b: { dm: string; person: string }) =>
    evaluateMemberKeys({ store, scope: SCOPE, ownKey: null, members: [{ serverUserId: memberId, dmKeyBinding: b.dm, personKeyBinding: b.person }], myServerUserId: "me" });

  const legacy = await bindings({ sub: null });
  await run("user_bob", legacy);
  const before = getPeerPin(store, SCOPE, "user_bob");
  assert.ok(before?.personPublicKey && before.personProvenAt === undefined);
  assert.ok(markPeerCompared(store, SCOPE, "user_bob", { thumbprint: before.thumbprint, dmPublicKey: before.dmPublicKey, personPublicKey: before.personPublicKey }, 5));

  await run("user_bob", await bindings());
  const upgraded = getPeerPin(store, SCOPE, "user_bob");
  assert.ok(upgraded?.personProvenAt, "the v2 bindings didn't mark the pin proven");
  assert.deepEqual(
    [upgraded.thumbprint, upgraded.dmPublicKey, upgraded.personPublicKey, upgraded.comparedAt],
    [before.thumbprint, before.dmPublicKey, before.personPublicKey, 5],
  );

  const downgraded = await run("user_bob", legacy);
  assert.equal(downgraded.user_bob.personKey.kind, "unusable", "a legacy person binding stripped the proof");
  assert.equal(pinPersonKey(store, SCOPE, "user_bob", await verifyPersonKeyBinding(legacy.person, SCOPE, "user_bob")), null);
  assert.ok(getPeerPin(store, SCOPE, "user_bob")?.personProvenAt);

  /* ── Bob's keys, legacy, on a row that isn't Bob's: refused, listed or not ── */

  pinPeerKey(store, SCOPE, "user_phantom", await verifyDmKeyBinding(legacy.dm, SCOPE));
  const phantomPerson = await evaluatePersonKey({ store, scope: SCOPE, memberId: "user_phantom", binding: legacy.person });
  assert.equal(phantomPerson.kind, "unusable");

  /* ── trust: with requireProof only the proven pin counts ──────────────────── */

  const own = derivePersonKeyPair(seed(3), SCOPE).publicKey;
  const phantomPin = getPeerPin(store, SCOPE, "user_phantom");
  assert.ok(phantomPin);
  pins[`${SCOPE} user_phantom`] = { ...phantomPin, personPublicKey: before.personPublicKey };
  const cert = { scope: SCOPE, personPublicKey: derivePersonKeyPair(seed(7), SCOPE).publicKey } as Parameters<ReturnType<typeof trustPinnedPersonKeys>>[0];
  const trust = (requireProof: boolean, memberIds: string[]) => trustPinnedPersonKeys({ store, scope: SCOPE, memberIds, ownPersonKey: own, requireProof })(cert);
  assert.equal(trust(false, ["user_phantom"]), true, "legacy pins still count while proofs are optional");
  assert.equal(trust(true, ["user_phantom"]), false, "a legacy pin was trusted with requireProof");
  assert.equal(trust(true, ["user_bob"]), true);
}

/* ── one seed on two rows proves for both ─────────────────────────────────── */

{
  pins = {};
  const run = (memberId: string, b: { dm: string; person: string }) =>
    evaluateMemberKeys({ store, scope: SCOPE, ownKey: null, members: [{ serverUserId: memberId, dmKeyBinding: b.dm, personKeyBinding: b.person }], myServerUserId: "me" });
  await run("user_bob", await bindings());
  await run("guest_bob", await bindings({ sub: "guest_bob" }));
  for (const id of ["user_bob", "guest_bob"]) {
    const pin = getPeerPin(store, SCOPE, id);
    assert.ok(pin?.personProvenAt, `${id} wasn't pinned proven`);
  }
}

console.log("binding-pop: the vectors hold, a binding proves its key for its member only, copies and downgrades are refused, and requireProof trusts proven pins only");
