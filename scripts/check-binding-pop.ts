/**
 * Proof of possession on the DM and person key bindings (GRYT-2689, GRYT-2692). The vectors are
 * shared with GrytRS: if one fails, the wire format moved. Do not update a vector.
 */

import assert from "node:assert/strict";

import { ED25519_TORSION_SUBGROUP, ed25519, x25519 } from "@noble/curves/ed25519.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { p256 } from "@noble/curves/nist.js";

import {
  asIdentityScope,
  bindingPopMessage,
  decideSealing,
  deriveDmKeyPair,
  derivePersonKeyPair,
  DM_POP_CONTEXT,
  ed25519VerifyStrict,
  evaluateMemberKeys,
  evaluatePeerKey,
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
  xeddsaSign,
  xeddsaVerify,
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
  const dm = deriveDmKeyPair(seed(7), SCOPE);
  assert.equal(hex(person.privateKey), "0f2cbe02075f40b0504dd5eae2c3c34f5b3d81d7a8b0deec9110ed11ca14dd85");
  assert.equal(hex(dm.privateKey), "ca18f6080688a5c1ac3b83eae0962fe3fbf036cef360a2000cdae6c8c042a57d");
  assert.equal(hex(dm.publicKey), "87530ea4d52784a5f89991c3644d91aeb5c79304f7d15d0851f8e20395a96d75");

  const tail =
    "000b7372763a766563746f72730008757365725f626f622b36556f577744436b4c6a56304a2d7051473863305448786256684263705230415a4469667431596c35444d000000006939ddc0";
  const personMessage = bindingPopMessage(PERSON_POP_CONTEXT, SCOPE, "user_bob", thumbprint, 1765400000);
  const dmMessage = bindingPopMessage(DM_POP_CONTEXT, SCOPE, "user_bob", thumbprint, 1765400000);
  assert.equal(hex(personMessage), `677279742d6d6c732d706572736f6e2d706f702d7631${tail}`);
  assert.equal(hex(dmMessage), `677279742d646d2d6b65792d706f702d7631${tail}`);

  assert.equal(
    hex(ed25519.sign(personMessage, person.privateKey)),
    "abe6a17e22a57dfbd5bf793415d21a159200a54f3714eb1fe584658a071410a4720b359bac559a38371f85bdd0ea7c2ff12123cd05aae3a43430058f48463400",
  );
  const Z = Uint8Array.from({ length: 64 }, (_, i) => i);
  const dmPop = xeddsaSign(dm.privateKey, dmMessage, Z);
  assert.equal(
    hex(dmPop),
    "20b53ff9ea520e76669b0ae82147884a58e72ecb15086fffe84a31a874592edd0d995ffc28b64bade507715c0832a63d58c2260f91cce8304de21ab90b38f906",
  );
  assert.ok(xeddsaVerify(dm.publicKey, dmMessage, dmPop));
  assert.ok(!xeddsaVerify(dm.publicKey, personMessage, dmPop), "an XEdDSA signature passed over other bytes");

  // With `prev`, u16BE length and its bytes follow the time; without it the bytes above are unchanged.
  const prevTail = `${tail}000a757365725f6775657374`;
  const personMoved = bindingPopMessage(PERSON_POP_CONTEXT, SCOPE, "user_bob", thumbprint, 1765400000, "user_guest");
  const dmMoved = bindingPopMessage(DM_POP_CONTEXT, SCOPE, "user_bob", thumbprint, 1765400000, "user_guest");
  assert.equal(hex(personMoved), `677279742d6d6c732d706572736f6e2d706f702d7631${prevTail}`);
  assert.equal(hex(dmMoved), `677279742d646d2d6b65792d706f702d7631${prevTail}`);
  assert.equal(
    hex(ed25519.sign(personMoved, person.privateKey)),
    "490cef82a5db94ae9f615973e7a404df3bd41aa4fd2514ac44be46a5c6f6186deea421a264310fa0b99daa354215a0d37f123746a41ef76c50fb68f2cda22a0d",
  );
  assert.equal(
    hex(xeddsaSign(dm.privateKey, dmMoved, Z)),
    "45fc0925007d7a1d0cf1bccf26cec9f77090c6abb40995c62e1dc2780477fe104d5b0adbdf8ca8c8159fe5e82e8fd48d0e1d4bb469c93e7297705da285f09e00",
  );
}

/* ── XEdDSA round trips, both signs of the Edwards key, and refuses the wrong key ── */

{
  for (let i = 0; i < 64; i++) {
    const key = x25519.utils.randomSecretKey();
    const message = Uint8Array.of(i, 1, 2);
    const signature = xeddsaSign(key, message);
    assert.ok(xeddsaVerify(x25519.getPublicKey(key), message, signature), `XEdDSA round trip ${i}`);
    assert.ok(!xeddsaVerify(x25519.getPublicKey(x25519.utils.randomSecretKey()), message, signature));
  }
  assert.throws(() => bindingPopMessage(DM_POP_CONTEXT, SCOPE, "", "t", 1), /empty/);
  assert.throws(() => bindingPopMessage(DM_POP_CONTEXT, SCOPE, "u", "t".repeat(256), 1), /too long/);
  assert.throws(() => bindingPopMessage(DM_POP_CONTEXT, SCOPE, "u", "t", 1.5), /whole number/);
}

/* ── verification is cofactorless and strict, like GrytRS's verify_strict ──── */

{
  const { Point } = ed25519;
  const leInt = (b: Uint8Array) => BigInt(`0x${hex(Uint8Array.from(b).reverse()) || "0"}`);
  const message = Uint8Array.of(1, 2, 3);
  const torsion = Point.fromHex(ED25519_TORSION_SUBGROUP[1]);
  // R carries a small-order part: a cofactored check takes it, a cofactorless one must not.
  const forge = (scalar: bigint, publicKey: Uint8Array) => {
    const r = 123456789n;
    const R = Point.BASE.multiply(r).add(torsion).toBytes();
    const k = Point.Fn.create(leInt(sha512(new Uint8Array([...R, ...publicKey, ...message]))));
    return new Uint8Array([...R, ...Point.Fn.toBytes(Point.Fn.add(r, Point.Fn.mul(k, scalar)))]);
  };

  const person = ed25519.utils.getExtendedPublicKey(derivePersonKeyPair(seed(7), SCOPE).privateKey);
  const forged = forge(person.scalar, person.pointBytes);
  assert.equal(ed25519.verify(forged, message, person.pointBytes, { zip215: false }), true, "the fixture no longer exercises the cofactor");
  assert.equal(ed25519VerifyStrict(person.pointBytes, message, forged), false, "a torsion component in R was accepted");

  const dm = deriveDmKeyPair(seed(7), SCOPE);
  const clamped = Uint8Array.from(dm.privateKey);
  clamped[0] &= 248;
  clamped[31] = (clamped[31] & 127) | 64;
  const E = Point.BASE.multiply(Point.Fn.create(leInt(clamped)));
  const negative = (E.toBytes()[31] & 0x80) !== 0;
  const a = negative ? Point.Fn.neg(Point.Fn.create(leInt(clamped))) : Point.Fn.create(leInt(clamped));
  const edwards = (negative ? E.negate() : E).toBytes();
  assert.equal(xeddsaVerify(dm.publicKey, message, forge(a, edwards)), false, "XEdDSA took a torsion component in R");

  const good = ed25519.sign(message, derivePersonKeyPair(seed(7), SCOPE).privateKey);
  assert.ok(ed25519VerifyStrict(person.pointBytes, message, good));
  const bigS = Point.Fn.toBytes(0n);
  const sPlusL = leInt(good.subarray(32)) + Point.Fn.ORDER;
  for (let i = 0; i < 32; i++) bigS[i] = Number((sPlusL >> BigInt(8 * i)) & 0xffn);
  assert.equal(ed25519VerifyStrict(person.pointBytes, message, new Uint8Array([...good.subarray(0, 32), ...bigS])), false, "S + L was accepted");
  const smallR = new Uint8Array([...Point.fromHex(ED25519_TORSION_SUBGROUP[1]).toBytes(), ...good.subarray(32)]);
  assert.equal(ed25519VerifyStrict(person.pointBytes, message, smallR), false, "a small-order R was accepted");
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

const bindings = async ({ who = bob, s = 7, sub = "user_bob" as string | null, personKey = derivePersonKeyPair(seed(s), SCOPE), prev = undefined as string | undefined } = {}) => {
  const dm = deriveDmKeyPair(seed(s), SCOPE);
  const proof = sub === null ? {} : { serverUserId: sub, ...(prev === undefined ? {} : { previousServerUserId: prev }) };
  return {
    dm: await signDmKeyBinding({
      dmPublicKey: dm.publicKey,
      scope: SCOPE,
      identityPrivateKey: who.privateKey,
      identityPublicJwk: who.publicJwk,
      ...(sub === null ? {} : { ...proof, dmPrivateKey: dm.privateKey }),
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
  assert.equal((await verifyDmKeyBinding(v2.dm, SCOPE, "user_bob")).proven, true);
  assert.equal((await verifyPersonKeyBinding(v2.person, SCOPE, "user_bob")).proven, true);
  assert.equal((await verifyDmKeyBinding(v2.dm, SCOPE)).proven, false, "proven without naming a member");
  await assert.rejects(verifyDmKeyBinding(v2.dm, SCOPE, "user_phantom"), /different member/);
  await assert.rejects(verifyPersonKeyBinding(v2.person, SCOPE, "user_phantom"), /different member/);

  const legacy = await bindings({ sub: null });
  assert.equal((await verifyDmKeyBinding(legacy.dm, SCOPE, "user_bob")).proven, false);
  assert.equal((await verifyPersonKeyBinding(legacy.person, SCOPE, "user_bob")).proven, false);

  const other = derivePersonKeyPair(seed(11), SCOPE);
  await assert.rejects(
    signPersonKeyBinding({ personPublicKey: derivePersonKeyPair(seed(7), SCOPE).publicKey, scope: SCOPE, identityPrivateKey: bob.privateKey, identityPublicJwk: bob.publicJwk, serverUserId: "user_bob", personPrivateKey: other.privateKey }),
    /not the person key/,
  );
  await assert.rejects(
    signDmKeyBinding({ dmPublicKey: new Uint8Array(32), scope: SCOPE, identityPrivateKey: bob.privateKey, identityPublicJwk: bob.publicJwk, serverUserId: "user_bob" }),
    /both/,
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
  assert.equal(states.user_phantom.decision.kind, "unusable");
  assert.equal(states.user_phantom.personKey.kind, "unusable");
  assert.equal(getPeerPin(store, SCOPE, "user_phantom"), null, "a copied binding was pinned");
}

/* ── in-place upgrade keeps the comparison, then a downgrade is refused ───── */

{
  const run = (memberId: string, b: { dm: string; person: string }) =>
    evaluateMemberKeys({ store, scope: SCOPE, ownKey: null, members: [{ serverUserId: memberId, dmKeyBinding: b.dm, personKeyBinding: b.person }], myServerUserId: "me" });

  const legacy = await bindings({ sub: null });
  await run("user_bob", legacy);
  const before = getPeerPin(store, SCOPE, "user_bob");
  assert.ok(before?.personPublicKey && before.dmProvenAt === undefined && before.personProvenAt === undefined);
  assert.ok(markPeerCompared(store, SCOPE, "user_bob", { thumbprint: before.thumbprint, dmPublicKey: before.dmPublicKey, personPublicKey: before.personPublicKey }, 5));

  await run("user_bob", await bindings());
  const upgraded = getPeerPin(store, SCOPE, "user_bob");
  assert.ok(upgraded?.dmProvenAt && upgraded.personProvenAt, "the v2 bindings didn't mark the pin proven");
  assert.deepEqual(
    [upgraded.thumbprint, upgraded.dmPublicKey, upgraded.personPublicKey, upgraded.comparedAt],
    [before.thumbprint, before.dmPublicKey, before.personPublicKey, 5],
  );

  const downgraded = await run("user_bob", legacy);
  assert.equal(downgraded.user_bob.decision.kind, "unusable", "a legacy DM binding stripped the proof");
  assert.equal(downgraded.user_bob.personKey.kind, "unusable", "a legacy person binding stripped the proof");
  assert.equal(pinPersonKey(store, SCOPE, "user_bob", await verifyPersonKeyBinding(legacy.person, SCOPE, "user_bob")), null);
  assert.ok(getPeerPin(store, SCOPE, "user_bob")?.personProvenAt);

  /* ── Bob's keys, legacy, on a row that isn't Bob's: refused, listed or not ── */

  const phantomDm = await evaluatePeerKey({ store, scope: SCOPE, memberId: "user_phantom", binding: legacy.dm });
  assert.equal(phantomDm.kind, "unusable");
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
  assert.equal(trust(false, ["user_phantom"]), false, "a legacy pin of a key proven for another row was trusted");
  assert.equal(trust(true, ["user_bob"]), true);

  // With Bob's pin gone, the legacy pin counts while proofs are optional, and not with requireProof.
  delete pins[`${SCOPE} user_bob`];
  assert.equal(trust(false, ["user_phantom"]), true, "legacy pins still count while proofs are optional");
  assert.equal(trust(true, ["user_phantom"]), false, "a legacy pin was trusted with requireProof");
}

/* ── two rows proving one key: the older one keeps it ─────────────────────── */

{
  pins = {};
  const run = (members: [string, { dm: string; person: string }][], now: number) =>
    evaluateMemberKeys({ store, scope: SCOPE, ownKey: null, members: members.map(([serverUserId, b]) => ({ serverUserId, dmKeyBinding: b.dm, personKeyBinding: b.person })), myServerUserId: "me", now });
  const bob = await bindings();
  const phantom = await bindings({ sub: "user_phantom" });
  const cert = { scope: SCOPE, personPublicKey: derivePersonKeyPair(seed(7), SCOPE).publicKey } as Parameters<ReturnType<typeof trustPinnedPersonKeys>>[0];
  const trust = (memberIds: string[], own = seed(3)) =>
    trustPinnedPersonKeys({ store, scope: SCOPE, memberIds, ownPersonKey: derivePersonKeyPair(own, SCOPE).publicKey })(cert);

  // Bob was here first, so a phantom showing up later with his keys is refused and never pinned.
  await run([["user_bob", bob]], 100);
  const later = await run([["user_phantom", phantom], ["user_bob", bob]], 200);
  assert.equal(later.user_phantom.decision.kind, "unusable", "a newer phantom with Bob's key was accepted");
  assert.equal(later.user_phantom.decision.kind === "unusable" && later.user_phantom.decision.heldBy, "user_bob");
  const refused = decideSealing({ members: [{ memberId: "user_phantom", keyState: later.user_phantom }], self: { memberId: "me", publicKey: new Uint8Array(32) } });
  assert.deepEqual(refused.kind === "plaintext" && refused.blockedBy, [{ memberId: "user_phantom", reason: "claimed" }]);
  assert.equal(later.user_phantom.personKey.kind, "unusable");
  assert.equal(getPeerPin(store, SCOPE, "user_phantom"), null, "the newer phantom was pinned");
  assert.equal(later.user_bob.decision.kind, "known", "the older pin lost its key to a newer phantom");
  assert.equal(later.user_bob.personKey.kind, "known");
  assert.equal(trust(["user_bob"]), true);
  assert.equal(trust(["user_phantom"]), false);

  // Bob's own pin from before proofs counts for his age once he proves it, so a proven phantom loses.
  pins = {};
  await run([["user_bob", await bindings({ sub: null })]], 100);
  const upgraded = await run([["user_phantom", phantom], ["user_bob", bob]], 200);
  assert.equal(upgraded.user_bob.decision.kind, "known");
  const settled = await run([["user_phantom", phantom], ["user_bob", bob]], 300);
  assert.equal(settled.user_phantom.decision.kind, "unusable");
  assert.equal(settled.user_bob.decision.kind, "known");
  assert.equal(trust(["user_bob"]), true, "a younger refused holder's pin blocked Bob");
  assert.equal(trust(["user_phantom"]), false);

  // Both first seen in one member list: nobody is older, so it's a conflict used for neither.
  pins = {};
  const together = await run([["user_bob", bob], ["user_phantom", phantom]], 100);
  assert.ok(together.user_phantom.decision.kind === "conflict" && together.user_phantom.decision.conflictWith === "user_bob");
  assert.equal(together.user_phantom.personKey.kind, "conflict");
  const again = await run([["user_bob", bob], ["user_phantom", phantom]], 200);
  assert.equal(again.user_bob.decision.kind, "conflict", "the row listed first was picked silently");
  assert.equal(again.user_bob.personKey.kind, "conflict");
  const sealing = decideSealing({ members: [{ memberId: "user_bob", keyState: again.user_bob }], self: { memberId: "me", publicKey: new Uint8Array(32) } });
  assert.deepEqual(sealing.kind === "plaintext" && sealing.blockedBy, [{ memberId: "user_bob", reason: "conflict" }]);
  assert.equal(trust(["user_bob"]), false, "a key proven on two rows was trusted for one");
  assert.equal(trust(["user_phantom"]), false, "a key proven on two rows was trusted for the phantom");

  // Comparing codes never settles it by forgetting the other row: the code doesn't name the member.
  const bobPin = getPeerPin(store, SCOPE, "user_bob");
  assert.ok(bobPin && markPeerCompared(store, SCOPE, "user_bob", bobPin));
  assert.ok(getPeerPin(store, SCOPE, "user_phantom"), "comparing codes forgot another row's pin");

  /* ── trust needs exactly one holder ─────────────────────────────────────── */

  pins = {};
  const legacy = await bindings({ sub: null });
  await run([["user_bob", legacy], ["user_twin", legacy]], 300);
  assert.equal(trust(["user_bob"]), true);
  assert.equal(trust(["user_bob", "user_bob"]), true, "a member listed twice counted as two");
  assert.equal(trust(["user_bob", "user_twin"]), false, "a key pinned for two listed members was trusted");
  assert.equal(trust(["user_bob"], seed(7)), false, "a key that is yours and pinned for a member was trusted");
  assert.equal(trust([], seed(7)), true);
}

/* ── a member who moved rows, and a proven claim over a legacy pin (round 6) ── */

{
  const run = (members: [string, { dm: string; person: string }][], now: number) =>
    evaluateMemberKeys({ store, scope: SCOPE, ownKey: null, members: members.map(([serverUserId, b]) => ({ serverUserId, dmKeyBinding: b.dm, personKeyBinding: b.person })), myServerUserId: "me", now });

  // The guest row's pin moves to the account row the key holder signed `prev` on, comparison and all.
  pins = {};
  await run([["user_guest", await bindings({ sub: "user_guest" })]], 100);
  const guestPin = getPeerPin(store, SCOPE, "user_guest");
  assert.ok(guestPin && markPeerCompared(store, SCOPE, "user_guest", guestPin, 150));
  const moved = await run([["user_bob", await bindings({ prev: "user_guest" })]], 200);
  assert.ok(moved.user_bob.decision.kind === "first" && moved.user_bob.decision.movedFrom === "user_guest");
  assert.equal(getPeerPin(store, SCOPE, "user_guest"), null, "the old row kept its pin after the move");
  const after = getPeerPin(store, SCOPE, "user_bob");
  assert.equal(after?.firstSeenAt, 100);
  assert.equal(after?.comparedAt, 150, "the move dropped the comparison");
  assert.ok(after?.personProvenAt !== undefined);
  assert.equal((await run([["user_bob", await bindings({ prev: "user_guest" })]], 300)).user_bob.personKey.kind, "known");

  // `prev` is inside the proof: edited into the payload it breaks the pop, and without it the old rule holds.
  pins = {};
  await run([["user_guest", await bindings({ sub: "user_guest" })]], 100);
  const plain = await bindings();
  const [h, body, sig] = plain.dm.split(".");
  const edited = { ...JSON.parse(Buffer.from(body, "base64url").toString()), prev: "user_guest" };
  const forged = `${h}.${Buffer.from(JSON.stringify(edited)).toString("base64url")}.${sig}`;
  assert.equal((await run([["user_bob", { dm: forged, person: plain.person }]], 200)).user_bob.decision.kind, "unusable");
  const noPrev = await run([["user_bob", plain]], 200);
  assert.ok(noPrev.user_bob.decision.kind === "unusable" && noPrev.user_bob.decision.heldBy === "user_guest");
  // A `prev` naming a row pinned with another key moves nothing.
  const elsewhere = await run([["user_bob", await bindings({ s: 9, prev: "user_guest" })]], 200);
  assert.notEqual(elsewhere.user_bob.decision.kind === "first" && elsewhere.user_bob.decision.movedFrom, "user_guest");
  assert.ok(getPeerPin(store, SCOPE, "user_guest"));

  // A legacy pin seen first doesn't beat a proven binding for the same key: proof outranks age.
  pins = {};
  await run([["user_phantom", await bindings({ sub: null })]], 100);
  const proven = await run([["user_bob", await bindings()], ["user_phantom", await bindings({ sub: null })]], 200);
  assert.equal(proven.user_bob.decision.kind, "first", "an older legacy pin beat a proven binding");
  assert.equal(proven.user_phantom.decision.kind, "unusable");
}

/* ── a refusal leaves the refused row's pin exactly as it was (round 7) ── */

{
  const run = (members: [string, { dm: string; person: string }][], now: number) =>
    evaluateMemberKeys({ store, scope: SCOPE, ownKey: null, members: members.map(([serverUserId, b]) => ({ serverUserId, dmKeyBinding: b.dm, personKeyBinding: b.person })), myServerUserId: "me", now });
  const host = await identity();

  // Bob is pinned and compared. A host row Q holds a host key from earlier.
  pins = {};
  await run([["user_bob", await bindings()]], 1000);
  const pinned = getPeerPin(store, SCOPE, "user_bob");
  assert.ok(pinned && markPeerCompared(store, SCOPE, "user_bob", pinned, 1001));
  const compared = structuredClone(getPeerPin(store, SCOPE, "user_bob"));
  await run([["user_q", await bindings({ who: host, s: 13, sub: "user_q" })]], 500);

  // The host shows Bob's row with Q's key: refused, and Bob's pin is untouched.
  const taken = await run([["user_bob", await bindings({ who: host, s: 13 })]], 2000);
  assert.equal(taken.user_bob.decision.kind, "unusable");
  assert.deepEqual(getPeerPin(store, SCOPE, "user_bob"), compared, "a refused binding changed Bob's compared pin");

  // So a fresh key on Bob's row afterwards reads as changed, never as first.
  const fresh = await run([["user_bob", await bindings({ who: host, s: 17 })]], 3000);
  assert.equal(fresh.user_bob.decision.kind, "changed", "a stripped pin let a fresh key through as first");
  assert.deepEqual(getPeerPin(store, SCOPE, "user_bob"), compared);
}

console.log("binding-pop: the vectors hold, a binding proves its key for its member only, copies and downgrades are refused, requireProof trusts proven pins only, and trust needs exactly one holder, the row that held a key first keeps it, and verification is cofactorless");
