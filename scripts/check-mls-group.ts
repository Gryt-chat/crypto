/**
 * A DM through the group engine, over the wire and through saved state at every step. Two
 * people, three devices, one of them removed, and the things a DM has to refuse.
 */

import assert from "node:assert/strict";

import {
  addMlsMembers,
  asIdentityScope,
  base64Url,
  createMlsDevice,
  createMlsGroup,
  decodeMlsGroupState,
  type MlsGroupState,
  type MlsTrust,
  decryptMlsMessage,
  derivePersonKeyPair,
  encodeMlsGroupState,
  encryptMlsMessage,
  forgetMlsSecrets,
  generateMlsKeyPackage,
  inspectMlsMessage,
  joinMlsGroup,
  MLS_CIPHERSUITE,
  MLS_KEY_PACKAGE_BACKDATE,
  MLS_KEY_PACKAGE_LIFETIME,
  mlsCiphersuite,
  mlsGroupInfo,
  mlsGroupMembers,
  mlsMessageSender,
  mlsWelcomeRefs,
  processMlsMessage,
  readMlsKeyPackage,
  removeMlsMembers,
  updateMlsLeaf,
} from "../dist/index.js";
import {
  createCommit,
  decodeMlsMessage,
  defaultCapabilities,
  defaultLifetime,
  encodeMlsMessage,
  generateKeyPackageWithKey,
} from "ts-mls";

const SCOPE = asIdentityScope("srv:engine");
const seed = (n: number) => Uint8Array.from({ length: 32 }, (_, i) => (i * n + n) % 251);
const text = (s: string) => new TextEncoder().encode(s);
const read = (b: Uint8Array) => new TextDecoder().decode(b);
const hex = (b: Uint8Array) => Buffer.from(b).toString("hex");

const KARI = seed(3);
const MIA = seed(5);
const people = new Set([KARI, MIA].map((s) => hex(derivePersonKeyPair(s, SCOPE).publicKey)));
const trust: MlsTrust = { scope: SCOPE, trustPersonKey: (c) => people.has(hex(c.personPublicKey)) };

// Every step goes through bytes, the way a client that restarted would pick it up.
const reload = (state: MlsGroupState) => decodeMlsGroupState(encodeMlsGroupState(state), trust);

const kariLaptop = createMlsDevice({ seed: KARI, scope: SCOPE, deviceName: "laptop" });
const kariPhone = createMlsDevice({ seed: KARI, scope: SCOPE, deviceName: "phone" });
const miaPhone = createMlsDevice({ seed: MIA, scope: SCOPE, deviceName: "phone" });

/* ── KeyPackages: what the server checks on upload ─────────────────────── */

const kpKariPhone = await generateMlsKeyPackage(kariPhone);
const kpMia = await generateMlsKeyPackage(miaPhone);
{
  const seen = await readMlsKeyPackage(kpMia.keyPackage, SCOPE);
  assert.equal(seen.certificate.deviceId, miaPhone.deviceId);
  assert.equal(seen.ref, kpMia.ref);
  await assert.rejects(readMlsKeyPackage(kpMia.keyPackage, asIdentityScope("srv:other")), /no device certificate/);
  const bad = kpMia.keyPackage.slice();
  bad[bad.length - 3] ^= 1;
  await assert.rejects(readMlsKeyPackage(bad, SCOPE), "a KeyPackage with a broken signature was accepted");
  await assert.rejects(readMlsKeyPackage(kpMia.keyPackage.slice(0, -1), SCOPE), /one whole MLS message/);
}

/* ── KeyPackages last 30 days from an hour back, edges included ─────────── */

{
  const DAY = 24 * 60 * 60;
  const now = Math.floor(Date.now() / 1000);
  assert.equal(MLS_KEY_PACKAGE_LIFETIME, 30 * DAY);

  const kp = await generateMlsKeyPackage(miaPhone, now);
  const from = now - MLS_KEY_PACKAGE_BACKDATE;
  const to = from + MLS_KEY_PACKAGE_LIFETIME;
  assert.equal(kp.expiresAt, to);
  const decoded = decodeMlsMessage(kp.keyPackage, 0)?.[0];
  assert.ok(decoded?.wireformat === "mls_key_package", "the KeyPackage didn't decode as one");
  const lifetime = decoded.keyPackage.leafNode.lifetime;
  assert.deepEqual(lifetime, { notBefore: BigInt(from), notAfter: BigInt(to) });

  await assert.rejects(readMlsKeyPackage(kp.keyPackage, SCOPE, from - 1), /isn't valid yet/);
  assert.equal((await readMlsKeyPackage(kp.keyPackage, SCOPE, from)).expiresAt, to);
  assert.equal((await readMlsKeyPackage(kp.keyPackage, SCOPE, to)).expiresAt, to);
  await assert.rejects(readMlsKeyPackage(kp.keyPackage, SCOPE, to + 1), /expired/);
  assert.equal((await readMlsKeyPackage(kpMia.keyPackage, SCOPE)).expiresAt > now + 29 * DAY, true);

  // Lifetimes the engine never writes: ts-mls's own default runs to 2^63, and one runs backwards.
  const cs = await mlsCiphersuite();
  const custom = async (lt: typeof defaultLifetime) => {
    const { publicPackage } = await generateKeyPackageWithKey(
      { credentialType: "basic", identity: miaPhone.certificate },
      { ...defaultCapabilities(), ciphersuites: [MLS_CIPHERSUITE] },
      lt,
      [],
      { signKey: miaPhone.signKey, publicKey: miaPhone.publicKey },
      cs,
    );
    return encodeMlsMessage({ version: "mls10", wireformat: "mls_key_package", keyPackage: publicPackage });
  };
  const forever = await custom(defaultLifetime);
  const overlong = await custom({ notBefore: BigInt(from), notAfter: BigInt(to + 1) });
  const backwards = await custom({ notBefore: BigInt(to), notAfter: BigInt(from) });
  for (const bad of [forever, overlong, backwards]) {
    await assert.rejects(readMlsKeyPackage(bad, SCOPE, now), /longer than 30 days/);
  }

  // Adding goes by this device's clock, which is also the one ts-mls checks against.
  const group = await createMlsGroup(kariLaptop, trust);
  const at = async (offset: number) => (await generateMlsKeyPackage(miaPhone, now + offset)).keyPackage;
  await assert.rejects(addMlsMembers(group, [await at(-31 * DAY)]), /expired/);
  await assert.rejects(addMlsMembers(group, [await at(2 * 60 * 60)]), /isn't valid yet/);
  await assert.rejects(addMlsMembers(group, [kpKariPhone.keyPackage, forever]), /longer than 30 days/);
  await assert.rejects(addMlsMembers(group, [overlong]), /longer than 30 days/);
  for (const offset of [-(30 * DAY - 2 * 60 * 60), 50 * 60]) {
    const ok = await addMlsMembers(group, [await at(offset)]);
    assert.equal(mlsGroupInfo(ok.state).epoch, 1n, `a KeyPackage made ${offset} seconds from now wasn't added`);
  }
  assert.equal(mlsGroupInfo(group).epoch, 0n);
  await assert.rejects(generateMlsKeyPackage(miaPhone, 1.5), /whole seconds/);
}

/* ── Kari's laptop starts the DM and adds Mia and her own phone ────────── */

let laptop = await createMlsGroup(kariLaptop, trust);
const added = await addMlsMembers(laptop, [kpMia.keyPackage, kpKariPhone.keyPackage]);
assert.ok(added.welcome, "adding Mia and the phone made no Welcome");
laptop = reload(added.state);
forgetMlsSecrets(added.consumed);

{
  const seen = inspectMlsMessage(added.commit);
  assert.deepEqual(
    { wireformat: seen.wireformat, epoch: seen.epoch, contentType: seen.contentType, groupId: seen.groupId },
    { wireformat: "mls_public_message", epoch: 0n, contentType: "commit", groupId: mlsGroupInfo(laptop).groupId },
    "the server can't read the epoch and type off a commit",
  );
  assert.deepEqual(new Set(mlsWelcomeRefs(added.welcome)), new Set([kpMia.ref, kpKariPhone.ref]));
}

let mia = reload(await joinMlsGroup(added.welcome, kpMia.keyPackage, kpMia.privatePackage, trust));
let phone = reload(await joinMlsGroup(added.welcome, kpKariPhone.keyPackage, kpKariPhone.privatePackage, trust));
assert.equal(mlsGroupInfo(mia).epoch, 1n);
assert.deepEqual(
  mlsGroupMembers(mia, SCOPE).map((m) => m.certificate.deviceName).sort(),
  ["laptop", "phone", "phone"],
);

/* ── messages go every way, and each one is padded ─────────────────────── */

async function send(from: MlsGroupState, to: MlsGroupState[], words: string) {
  const out = await encryptMlsMessage(from, text(words));
  const seen = inspectMlsMessage(out.message);
  assert.equal(seen.wireformat, "mls_private_message");
  assert.equal(seen.contentType, "application");
  const results = [];
  for (const state of to) {
    const r = await decryptMlsMessage(state, out.message);
    assert.equal(read(r.plaintext), words);
    results.push(reload(r.state));
  }
  return { from: reload(out.state), to: results, bytes: out.message };
}

{
  const a = await send(laptop, [mia, phone], "hei Mia");
  [laptop, mia, phone] = [a.from, ...a.to];
  const b = await send(mia, [laptop, phone], "hei Kari");
  [mia, laptop, phone] = [b.from, ...b.to];

  // Text plus its length prefix, rounded up to 256: two lengths in one step look the same.
  const prefix = (n: number) => {
    if (n < 64) return 1;
    return n < 16384 ? 2 : 4;
  };
  const step = (n: number) => Math.ceil((n + prefix(n)) / 256);
  const sizes = new Map();
  for (const n of [0, 1, 62, 63, 64, 200, 254, 255, 300, 510, 511, 16380, 16381, 16383, 16384, 16400]) {
    const out = await encryptMlsMessage(laptop, text("x".repeat(n)));
    laptop = out.state;
    mia = (await decryptMlsMessage(mia, out.message)).state;
    const size = sizes.get(step(n));
    if (size !== undefined) assert.equal(out.message.length, size, `${n} bytes of text came out a different size from others in its step`);
    sizes.set(step(n), out.message.length);
  }
  assert.equal(sizes.get(2) - sizes.get(1), 256, "the step is not 256 bytes");
  assert.equal(sizes.size, 5);

  // The sender's leaf, read without using up the key the message is then decrypted with.
  const out = await encryptMlsMessage(laptop, text("from the laptop"));
  laptop = out.state;
  assert.equal((await mlsMessageSender(mia, out.message, SCOPE))?.deviceId, kariLaptop.deviceId);
  assert.equal((await mlsMessageSender(laptop, out.message, SCOPE))?.deviceId, kariLaptop.deviceId);
  assert.equal(await mlsMessageSender(mia, out.message, asIdentityScope("srv:other")), null);
  assert.equal(await mlsMessageSender(mia, added.commit, SCOPE), null);
  mia = (await decryptMlsMessage(mia, out.message)).state;
}

/* ── a DM refuses what could let the server or a member widen it ───────── */

{
  const cs = await mlsCiphersuite();
  const extensions = await createCommit(
    { state: laptop, cipherSuite: cs },
    { extraProposals: [{ proposalType: "group_context_extensions", groupContextExtensions: { extensions: [] } }], wireAsPublicMessage: true },
  );
  await assert.rejects(
    processMlsMessage(mia, encodeMlsMessage(extensions.commit)),
    /isn't allowed in a DM/,
    "a DM took a commit that changes the group's extensions",
  );

  const other = await createMlsGroup(miaPhone, trust);
  const stray = await encryptMlsMessage(other, text("wrong group"));
  await assert.rejects(processMlsMessage(mia, stray.message), /another group/);
  await assert.rejects(decryptMlsMessage(mia, added.commit), /application message/);
}

/* ── Kari removes her phone; the phone is out and knows it ─────────────── */

{
  const removed = await removeMlsMembers(laptop, [kariPhone.deviceId], SCOPE);
  const r1 = await processMlsMessage(mia, removed.commit);
  const r2 = await processMlsMessage(phone, removed.commit);
  assert.ok(r1.kind === "handshake" && r2.kind === "handshake", "a removal came back as an application message");
  assert.equal(r1.removed, false);
  assert.equal(r2.removed, true, "the phone doesn't know it was removed");
  laptop = reload(removed.state);
  mia = reload(r1.state);
  phone = reload(r2.state);
  forgetMlsSecrets(removed.consumed);

  const after = await encryptMlsMessage(laptop, text("the phone can't read this"));
  laptop = after.state;
  await assert.rejects(decryptMlsMessage(phone, after.message), "a removed device read the next message");
  mia = (await decryptMlsMessage(mia, after.message)).state;
  assert.deepEqual(mlsGroupMembers(mia, SCOPE).map((m) => m.certificate.deviceId).sort(), [kariLaptop.deviceId, miaPhone.deviceId].sort());
  await assert.rejects(removeMlsMembers(laptop, [kariPhone.deviceId], SCOPE), /None of those devices/);
}

/* ── an update commit moves the epoch and both sides keep talking ──────── */

{
  const before = mlsGroupInfo(mia).epoch;
  const late = await encryptMlsMessage(laptop, text("sent before the update"));
  laptop = late.state;
  const update = await updateMlsLeaf(mia);
  laptop = reload((await processMlsMessage(laptop, update.commit)).state);
  mia = reload(update.state);
  assert.equal(mlsGroupInfo(mia).epoch, before + 1n);
  assert.equal((await mlsMessageSender(mia, late.message, SCOPE))?.deviceId, kariLaptop.deviceId, "an older epoch's sender wasn't found in that epoch's tree");
  assert.equal(read((await decryptMlsMessage(mia, late.message)).plaintext), "sent before the update");
  const m = await send(laptop, [mia], "after the update");
  assert.equal(mlsGroupInfo(m.to[0]).epoch, mlsGroupInfo(m.from).epoch);
}

/* ── the state encoding refuses what isn't its own ────────────────────── */

{
  const bytes = encodeMlsGroupState(mia);
  assert.equal(bytes[0], 1);
  assert.throws(() => decodeMlsGroupState(Uint8Array.of(2, ...bytes.subarray(1)), trust), /format/);
  assert.throws(() => decodeMlsGroupState(new Uint8Array([...bytes, 0]), trust), /damaged/);
  assert.equal(base64Url(decodeMlsGroupState(bytes, trust).groupContext.groupId), mlsGroupInfo(mia).groupId);
}

console.log("mls-group: a DM of three devices creates, adds, talks, removes and updates through saved state, pads, refuses what a DM shouldn't take, and only adds KeyPackages inside their 30 days");
