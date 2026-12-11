/**
 * The group engine for stage 1: KeyPackages, create, add, remove, update, process, encrypt,
 * decrypt, and state as bytes. Everything that crosses the network is MLS wire bytes.
 */

import {
  type CiphersuiteImpl,
  type ClientConfig,
  type ClientState,
  type IncomingMessageCallback,
  type KeyPackage,
  type LeafNode,
  type MLSMessage,
  type PrivateKeyPackage,
  type Proposal,
  createApplicationMessage,
  createCommit,
  createGroup,
  createGroupInfoWithExternalPubAndRatchetTree,
  decodeGroupState,
  decodeMlsMessage,
  defaultCapabilities,
  defaultKeyPackageEqualityConfig,
  defaultLifetimeConfig,
  emptyPskIndex,
  encodeGroupState,
  encodeMlsMessage,
  generateKeyPackageWithKey,
  getCiphersuiteFromName,
  getCiphersuiteImpl,
  joinGroup,
  joinGroupExternal,
  processMessage,
  zeroOutUint8Array,
} from "ts-mls";
import { ratchetTreeFromExtension } from "ts-mls/groupInfo.js";
import { makeKeyPackageRef, verifyKeyPackage } from "ts-mls/keyPackage.js";
import { decryptSenderData } from "ts-mls/privateMessage.js";

import { base64Url } from "./base64";
import { type TrustPersonKey, createMlsAuthenticationService, deviceCertificateOf } from "./mls-authentication";
import {
  type DeviceCertificate,
  generateDeviceId,
  generateDeviceSignatureKeyPair,
  signDeviceCertificate,
} from "./mls-device-certificate";
import { derivePersonKeyPair } from "./mls-person-key";
import { MLS_CIPHERSUITE, grytMlsCryptoProvider } from "./mls-provider";
import type { IdentityScope } from "./scope";

export type MlsGroupState = ClientState;

/** What every call that can meet a new leaf needs: the server, and who the client trusts on it. */
export interface MlsTrust {
  scope: IdentityScope;
  trustPersonKey: TrustPersonKey;
}

/** This device on one server: its leaf signature key and the certificate for it. */
export interface MlsDevice {
  signKey: Uint8Array;
  publicKey: Uint8Array;
  certificate: Uint8Array;
}

/** A new device on one server: a random leaf key, certified by the person key from the seed. */
export function createMlsDevice({
  seed,
  scope,
  deviceName,
  deviceId = generateDeviceId(),
}: {
  seed: Uint8Array;
  scope: IdentityScope;
  deviceName: string;
  deviceId?: string;
}): MlsDevice & { deviceId: string } {
  const person = derivePersonKeyPair(seed, scope);
  const leaf = generateDeviceSignatureKeyPair();
  const certificate = signDeviceCertificate({
    personPrivateKey: person.privateKey,
    scope,
    leafSignatureKey: leaf.publicKey,
    deviceId,
    deviceName,
  });
  person.privateKey.fill(0);
  return { signKey: leaf.signKey, publicKey: leaf.publicKey, certificate, deviceId };
}

let suite: Promise<CiphersuiteImpl> | undefined;
export function mlsCiphersuite(): Promise<CiphersuiteImpl> {
  suite ??= getCiphersuiteImpl(getCiphersuiteFromName(MLS_CIPHERSUITE), grytMlsCryptoProvider);
  return suite;
}

/** Keeps the previous epoch's keys for a while (design, section 2), and pads short messages. */
function clientConfig(trust: MlsTrust): ClientConfig {
  return {
    keyRetentionConfig: { retainKeysForGenerations: 10, retainKeysForEpochs: 4, maximumForwardRatchetSteps: 200 },
    lifetimeConfig: defaultLifetimeConfig,
    keyPackageEqualityConfig: defaultKeyPackageEqualityConfig,
    paddingConfig: { kind: "padUntilLength", padUntilLength: 256 },
    authService: createMlsAuthenticationService(trust),
  };
}

/**
 * DMs take adds, removes and updates from members, and an external join that only brings in its
 * own leaf (GRYT-1859). `processMlsMessage` then checks that joiner is a person already in the group.
 */
const dmPolicy: IncomingMessageCallback = (incoming) => {
  const allowed = (p: { proposal: Proposal; senderLeafIndex: number | undefined }) =>
    p.senderLeafIndex !== undefined && ["add", "remove", "update"].includes(String(p.proposal.proposalType));
  if (incoming.kind === "proposal") return allowed(incoming.proposal) ? "accept" : "reject";
  if (incoming.senderLeafIndex !== undefined) return incoming.proposals.every(allowed) ? "accept" : "reject";
  // An external commit: one external_init, and at most the joiner's own old leaf removed (resync).
  const kinds = incoming.proposals.map((p) => String(p.proposal.proposalType));
  const inits = kinds.filter((k) => k === "external_init").length;
  return inits === 1 && kinds.every((k) => k === "external_init" || k === "remove") ? "accept" : "reject";
};

function wire(message: MLSMessage): Uint8Array {
  return encodeMlsMessage(message);
}

function unwire(bytes: Uint8Array): MLSMessage {
  let decoded: ReturnType<typeof decodeMlsMessage>;
  try {
    decoded = decodeMlsMessage(bytes, 0);
  } catch {
    decoded = undefined;
  }
  if (!decoded || decoded[1] !== bytes.length) throw new Error("That isn't one whole MLS message.");
  return decoded[0];
}

function keyPackageOf(bytes: Uint8Array): KeyPackage {
  const m = unwire(bytes);
  if (m.wireformat !== "mls_key_package") throw new Error("That isn't a KeyPackage.");
  return m.keyPackage;
}

const capabilities = () => ({ ...defaultCapabilities(), ciphersuites: [MLS_CIPHERSUITE] });

/** In seconds. The same 30 days a server keeps MLS ciphertext for (design, decision 7). */
export const MLS_KEY_PACKAGE_LIFETIME = 30 * 24 * 60 * 60;
/** `notBefore` starts this far back, so a peer whose clock is up to an hour behind can use it. */
export const MLS_KEY_PACKAGE_BACKDATE = 60 * 60;

const nowSeconds = () => Math.floor(Date.now() / 1000);

/** Throws unless `now` is inside the lifetime and the lifetime is 30 days or less. */
function checkLifetime(kp: KeyPackage, now: number): number {
  if (kp.leafNode.leafNodeSource !== "key_package") throw new Error("That KeyPackage has no lifetime.");
  const { notBefore, notAfter } = kp.leafNode.lifetime;
  if (notAfter < notBefore || notAfter - notBefore > BigInt(MLS_KEY_PACKAGE_LIFETIME)) {
    throw new Error("That KeyPackage claims a lifetime longer than 30 days.");
  }
  if (BigInt(now) < notBefore) throw new Error("That KeyPackage isn't valid yet, so one of the two clocks is off.");
  if (BigInt(now) > notAfter) throw new Error("That KeyPackage has expired.");
  return Number(notAfter);
}

/**
 * One KeyPackage for this device, good for 30 days from an hour before `now`. Upload
 * `keyPackage`; keep `privatePackage` until it's used, and make a new one before `expiresAt`.
 */
export async function generateMlsKeyPackage(
  device: MlsDevice,
  now: number = nowSeconds(),
): Promise<{ keyPackage: Uint8Array; privatePackage: Uint8Array; ref: string; expiresAt: number }> {
  if (!Number.isSafeInteger(now) || now < MLS_KEY_PACKAGE_BACKDATE) throw new Error("`now` is whole seconds since the epoch.");
  const cs = await mlsCiphersuite();
  const notBefore = now - MLS_KEY_PACKAGE_BACKDATE;
  const { publicPackage, privatePackage } = await generateKeyPackageWithKey(
    { credentialType: "basic", identity: device.certificate },
    capabilities(),
    { notBefore: BigInt(notBefore), notAfter: BigInt(notBefore + MLS_KEY_PACKAGE_LIFETIME) },
    [],
    { signKey: device.signKey, publicKey: device.publicKey },
    cs,
  );
  const keys = [privatePackage.initPrivateKey, privatePackage.hpkePrivateKey, privatePackage.signaturePrivateKey];
  if (keys.some((k) => k.length !== 32)) throw new Error("A suite 1 private key is 32 bytes.");
  return {
    keyPackage: wire({ version: "mls10", wireformat: "mls_key_package", keyPackage: publicPackage }),
    privatePackage: new Uint8Array([1, ...keys[0], ...keys[1], ...keys[2]]),
    ref: base64Url(await makeKeyPackageRef(publicPackage, cs.hash)),
    expiresAt: notBefore + MLS_KEY_PACKAGE_LIFETIME,
  };
}

function readPrivatePackage(bytes: Uint8Array): PrivateKeyPackage {
  if (bytes.length !== 97 || bytes[0] !== 1) throw new Error("That isn't a private KeyPackage this version wrote.");
  return {
    initPrivateKey: bytes.slice(1, 33),
    hpkePrivateKey: bytes.slice(33, 65),
    signaturePrivateKey: bytes.slice(65, 97),
  };
}

/**
 * What the server checks on upload, and a client before adding: suite 1, in date, signed by its
 * leaf, and carrying a certificate for this server. Whose person key it is stays the client's call.
 */
export async function readMlsKeyPackage(
  bytes: Uint8Array,
  scope: IdentityScope,
  now: number = nowSeconds(),
): Promise<{ certificate: DeviceCertificate; ref: string; expiresAt: number }> {
  const cs = await mlsCiphersuite();
  const kp = keyPackageOf(bytes);
  if (kp.cipherSuite !== MLS_CIPHERSUITE) throw new Error("That KeyPackage isn't suite 1.");
  const expiresAt = checkLifetime(kp, now);
  if (!(await verifyKeyPackage(kp, cs.signature))) throw new Error("That KeyPackage's signature does not check out.");
  const certificate = deviceCertificateOf(kp.leafNode.credential, scope);
  if (!certificate) throw new Error("That KeyPackage has no device certificate for this server.");
  if (base64Url(certificate.leafSignatureKey) !== base64Url(kp.leafNode.signaturePublicKey)) {
    throw new Error("That KeyPackage's certificate is for a different leaf key.");
  }
  return { certificate, ref: base64Url(await makeKeyPackageRef(kp, cs.hash)), expiresAt };
}

/** A new group with only this device in it. `groupId` is random unless given. */
export async function createMlsGroup(
  device: MlsDevice,
  trust: MlsTrust,
  groupId: Uint8Array = crypto.getRandomValues(new Uint8Array(16)),
): Promise<MlsGroupState> {
  const cs = await mlsCiphersuite();
  const own = await generateMlsKeyPackage(device);
  return createGroup(groupId, keyPackageOf(own.keyPackage), readPrivatePackage(own.privatePackage), [], cs, clientConfig(trust));
}

/** The KeyPackage refs a Welcome is for, so the client can find which private package opens it. */
export function mlsWelcomeRefs(welcome: Uint8Array): string[] {
  const m = unwire(welcome);
  if (m.wireformat !== "mls_welcome") throw new Error("That isn't a Welcome.");
  return m.welcome.secrets.map((s) => base64Url(s.newMember));
}

export async function joinMlsGroup(
  welcome: Uint8Array,
  keyPackage: Uint8Array,
  privatePackage: Uint8Array,
  trust: MlsTrust,
): Promise<MlsGroupState> {
  const m = unwire(welcome);
  if (m.wireformat !== "mls_welcome") throw new Error("That isn't a Welcome.");
  const kp = keyPackageOf(keyPackage);
  return joinGroup(m.welcome, kp, readPrivatePackage(privatePackage), emptyPskIndex, await mlsCiphersuite(), undefined, undefined, clientConfig(trust));
}

/**
 * A commit is sent in the clear as a PublicMessage (design, section 2). Keep the old state until
 * the server accepts it, then call `forgetMlsSecrets(consumed)`.
 */
export interface MlsCommit {
  state: MlsGroupState;
  commit: Uint8Array;
  welcome?: Uint8Array;
  consumed: Uint8Array[];
}

async function commit(state: MlsGroupState, proposals: Proposal[]): Promise<MlsCommit> {
  const r = await createCommit(
    { state, cipherSuite: await mlsCiphersuite() },
    { extraProposals: proposals, ratchetTreeExtension: true, wireAsPublicMessage: true },
  );
  return {
    state: r.newState,
    commit: wire(r.commit),
    welcome: r.welcome && wire({ version: "mls10", wireformat: "mls_welcome", welcome: r.welcome }),
    consumed: r.consumed,
  };
}

/** Adds devices, and returns the Welcome for them. Refuses any KeyPackage out of date by this clock. */
export async function addMlsMembers(state: MlsGroupState, keyPackages: Uint8Array[]): Promise<MlsCommit> {
  if (keyPackages.length === 0) throw new Error("Nobody to add.");
  const now = nowSeconds();
  const decoded = keyPackages.map(keyPackageOf);
  for (const kp of decoded) checkLifetime(kp, now);
  return commit(state, decoded.map((kp) => ({ proposalType: "add", add: { keyPackage: kp } })));
}

/** Removes every leaf whose certificate carries one of these device ids. */
export async function removeMlsMembers(state: MlsGroupState, deviceIds: string[], scope: IdentityScope): Promise<MlsCommit> {
  const leaves = mlsGroupMembers(state, scope).filter((m) => deviceIds.includes(m.certificate.deviceId));
  if (leaves.length === 0) throw new Error("None of those devices are in this group.");
  return commit(state, leaves.map((m) => ({ proposalType: "remove", remove: { removed: m.leafIndex } })));
}

/** An empty commit, which gives this leaf fresh keys. The design has one a week. */
export async function updateMlsLeaf(state: MlsGroupState): Promise<MlsCommit> {
  return commit(state, []);
}

/** Zero what the last step used up. After this the state it came from is dead. */
export function forgetMlsSecrets(consumed: Uint8Array[]): void {
  for (const secret of consumed) zeroOutUint8Array(secret);
}

/** MLS's variable-length prefix for a message of n bytes. */
function lengthPrefixBytes(n: number): number {
  if (n < 64) return 1;
  return n < 16384 ? 2 : 4;
}

/** Pads to a 256-byte step, so the server sees only roughly how long a message is. */
export async function encryptMlsMessage(
  state: MlsGroupState,
  plaintext: Uint8Array,
): Promise<{ state: MlsGroupState; message: Uint8Array }> {
  // The length prefix grows at 64 and 16,384 bytes, so it counts towards the step.
  const n = plaintext.length;
  const padding = (256 - ((n + lengthPrefixBytes(n)) % 256)) % 256;
  const padded = { ...state, clientConfig: { ...state.clientConfig, paddingConfig: { kind: "alwaysPad" as const, paddingLength: padding } } };
  const r = await createApplicationMessage(padded, plaintext, await mlsCiphersuite());
  forgetMlsSecrets(r.consumed);
  return {
    state: { ...r.newState, clientConfig: state.clientConfig },
    message: wire({ version: "mls10", wireformat: "mls_private_message", privateMessage: r.privateMessage }),
  };
}

export type MlsProcessed =
  | { kind: "application"; state: MlsGroupState; plaintext: Uint8Array }
  | { kind: "handshake"; state: MlsGroupState; removed: boolean };

/**
 * A commit, a proposal or a message. Throws on anything it can't or won't accept. Without `scope`
 * an external join is refused, since who joined can't be checked.
 */
export async function processMlsMessage(state: MlsGroupState, bytes: Uint8Array, scope?: IdentityScope): Promise<MlsProcessed> {
  const m = unwire(bytes);
  if (m.wireformat !== "mls_private_message" && m.wireformat !== "mls_public_message") {
    throw new Error("That isn't a group message.");
  }
  const groupId = m.wireformat === "mls_private_message" ? m.privateMessage.groupId : m.publicMessage.content.groupId;
  if (base64Url(groupId) !== base64Url(state.groupContext.groupId)) throw new Error("That message is for another group.");

  const r = await processMessage(m, state, emptyPskIndex, dmPolicy, await mlsCiphersuite());
  // Checked before the old epoch's secrets go, so a refusal leaves the caller's state usable.
  if (r.kind !== "applicationMessage" && r.actionTaken === "accept" && m.wireformat === "mls_public_message") {
    if (m.publicMessage.content.sender.senderType === "new_member_commit") {
      if (!scope) throw new Error("An external join needs the scope to check who joined.");
      checkExternalJoin(state, r.newState, scope);
    }
  }
  forgetMlsSecrets(r.consumed);
  if (r.kind === "applicationMessage") return { kind: "application", state: r.newState, plaintext: r.message };
  if (r.actionTaken !== "accept") throw new Error("That commit or proposal isn't allowed in a DM.");
  return { kind: "handshake", state: r.newState, removed: r.newState.groupActiveState.kind === "removedFromGroup" };
}

/**
 * What a device outside the group needs to join it by itself: the GroupInfo with the external
 * public key and the tree, signed by this member. Public, so the server may hold it.
 */
export async function mlsGroupInfoForJoining(state: MlsGroupState): Promise<Uint8Array> {
  const groupInfo = await createGroupInfoWithExternalPubAndRatchetTree(state, [], await mlsCiphersuite());
  return wire({ version: "mls10", wireformat: "mls_group_info", groupInfo });
}

/**
 * The device ids with a leaf in a GroupInfo's tree. Nothing is verified: it's for telling whether
 * anybody is left to add this device, never for trusting anyone.
 */
export function mlsGroupInfoDeviceIds(groupInfo: Uint8Array, scope: IdentityScope): string[] {
  const m = unwire(groupInfo);
  if (m.wireformat !== "mls_group_info") throw new Error("That isn't a GroupInfo.");
  return (ratchetTreeFromExtension(m.groupInfo) ?? []).flatMap((n) => {
    const c = n?.nodeType === "leaf" ? deviceCertificateOf(n.leaf.credential, scope) : null;
    return c ? [c.deviceId] : [];
  });
}

/**
 * Joins from a GroupInfo with an external commit, as this device. If the tree still has this
 * device's leaf (it lost its state), the join replaces it. Send `commit` like any other.
 */
export async function joinMlsGroupExternally({
  groupInfo,
  device,
  trust,
}: {
  groupInfo: Uint8Array;
  device: MlsDevice;
  trust: MlsTrust;
}): Promise<{ state: MlsGroupState; commit: Uint8Array }> {
  const m = unwire(groupInfo);
  if (m.wireformat !== "mls_group_info") throw new Error("That isn't a GroupInfo.");
  const leaves = (ratchetTreeFromExtension(m.groupInfo) ?? []).flatMap((n) => (n?.nodeType === "leaf" ? [n.leaf] : []));
  // Members refuse a join by a person with no leaf left, and once the server has it nobody gets past it.
  const mine = deviceCertificateOf({ credentialType: "basic", identity: device.certificate }, trust.scope);
  if (!mine || !leaves.some((l) => personOfLeaf(l, trust.scope) === personOf(mine))) {
    throw new Error("None of your devices is in this DM any more, so a member has to add this one.");
  }
  const own = await generateMlsKeyPackage(device);
  // ts-mls finds the old leaf by signature key the same way, and breaks if it isn't there.
  const resync = leaves.some((l) => base64Url(l.signaturePublicKey) === base64Url(device.publicKey));
  const r = await joinGroupExternal(
    m.groupInfo,
    keyPackageOf(own.keyPackage),
    readPrivatePackage(own.privatePackage),
    resync,
    await mlsCiphersuite(),
    undefined,
    clientConfig(trust),
  );
  return { state: r.newState, commit: wire({ version: "mls10", wireformat: "mls_public_message", publicMessage: r.publicMessage }) };
}

const personOf = (c: DeviceCertificate) => base64Url(c.personPublicKey);
const personOfLeaf = (l: LeafNode, scope: IdentityScope) => {
  const c = deviceCertificateOf(l.credential, scope);
  return c ? personOf(c) : null;
};
/** Every leaf with the person it belongs to, keyed by its encryption key, which a rejoin always renews. */
function leavesOf(state: MlsGroupState, scope: IdentityScope): Map<string, string> {
  const out = new Map<string, string>();
  state.ratchetTree.forEach((node, index) => {
    if (index % 2 !== 0 || node?.nodeType !== "leaf") return;
    const certificate = deviceCertificateOf(node.leaf.credential, scope);
    if (!certificate) throw new Error("A leaf in this group has no certificate, which the checks should have refused.");
    out.set(base64Url(node.leaf.hpkePublicKey), personOf(certificate));
  });
  return out;
}

/**
 * After an external commit: exactly one device came in, it belongs to somebody already in the
 * group, and the only leaf it took out was its own person's. A valid certificate can't add a person.
 */
function checkExternalJoin(before: MlsGroupState, after: MlsGroupState, scope: IdentityScope): void {
  const was = leavesOf(before, scope);
  const now = leavesOf(after, scope);
  const joined = [...now].filter(([key]) => !was.has(key)).map(([, person]) => person);
  if (joined.length !== 1 || ![...was.values()].includes(joined[0])) {
    throw new Error("An external join may only bring in a device of somebody already in this DM.");
  }
  if ([...was].some(([key, person]) => !now.has(key) && person !== joined[0])) {
    throw new Error("An external join may only take out its own person's leaf.");
  }
}

/**
 * Whose leaf sent a private message, read from its sender data in the tree of its epoch. Uses up
 * no key. Unverified on its own: `processMlsMessage` then checks the signature against this leaf.
 */
export async function mlsMessageSender(state: MlsGroupState, bytes: Uint8Array, scope: IdentityScope): Promise<DeviceCertificate | null> {
  const m = unwire(bytes);
  if (m.wireformat !== "mls_private_message") return null;
  const pm = m.privateMessage;
  const at = pm.epoch < state.groupContext.epoch
    ? state.historicalReceiverData.get(pm.epoch)
    : { senderDataSecret: state.keySchedule.senderDataSecret, ratchetTree: state.ratchetTree };
  if (!at) return null;
  const sender = await decryptSenderData(pm, at.senderDataSecret, await mlsCiphersuite()).catch(() => undefined);
  const node = sender ? at.ratchetTree[sender.leafIndex * 2] : undefined;
  return node?.nodeType === "leaf" ? deviceCertificateOf(node.leaf.credential, scope) : null;
}

/** `processMlsMessage` for when only a message will do. */
export async function decryptMlsMessage(
  state: MlsGroupState,
  bytes: Uint8Array,
): Promise<{ state: MlsGroupState; plaintext: Uint8Array }> {
  const m = unwire(bytes);
  if (m.wireformat !== "mls_private_message" || m.privateMessage.contentType !== "application") {
    throw new Error("That isn't an application message.");
  }
  const r = await processMlsMessage(state, bytes);
  if (r.kind !== "application") throw new Error("That isn't an application message.");
  return r;
}

/** Who's in the group, one entry per device, with the certificate each leaf carries. */
export function mlsGroupMembers(
  state: MlsGroupState,
  scope: IdentityScope,
): { leafIndex: number; certificate: DeviceCertificate }[] {
  const out: { leafIndex: number; certificate: DeviceCertificate }[] = [];
  state.ratchetTree.forEach((node, index) => {
    if (index % 2 !== 0 || node?.nodeType !== "leaf") return;
    const certificate = deviceCertificateOf(node.leaf.credential, scope);
    if (!certificate) throw new Error("A leaf in this group has no certificate, which the checks should have refused.");
    out.push({ leafIndex: index / 2, certificate });
  });
  return out;
}

export function mlsGroupInfo(state: MlsGroupState): { groupId: string; epoch: bigint } {
  return { groupId: base64Url(state.groupContext.groupId), epoch: state.groupContext.epoch };
}

/** What the server orders by, read without any keys. */
export function inspectMlsMessage(bytes: Uint8Array): {
  wireformat: MLSMessage["wireformat"];
  groupId?: string;
  epoch?: bigint;
  contentType?: "application" | "proposal" | "commit";
} {
  const m = unwire(bytes);
  if (m.wireformat === "mls_private_message") {
    const p = m.privateMessage;
    return { wireformat: m.wireformat, groupId: base64Url(p.groupId), epoch: p.epoch, contentType: p.contentType };
  }
  if (m.wireformat === "mls_public_message") {
    const c = m.publicMessage.content;
    return { wireformat: m.wireformat, groupId: base64Url(c.groupId), epoch: c.epoch, contentType: c.contentType };
  }
  return { wireformat: m.wireformat };
}

const STATE_FORMAT = 1;

/** Save this after every step, in the same write as the cursor (design, section 2). */
export function encodeMlsGroupState(state: MlsGroupState): Uint8Array {
  const body = encodeGroupState(state);
  const out = new Uint8Array(body.length + 1);
  out[0] = STATE_FORMAT;
  out.set(body, 1);
  return out;
}

export function decodeMlsGroupState(bytes: Uint8Array, trust: MlsTrust): MlsGroupState {
  if (bytes[0] !== STATE_FORMAT) throw new Error("That group state is a format this version can't read.");
  const body = bytes.subarray(1);
  let decoded: ReturnType<typeof decodeGroupState>;
  try {
    decoded = decodeGroupState(body, 0);
  } catch {
    decoded = undefined;
  }
  if (!decoded || decoded[1] !== body.length) throw new Error("That group state is damaged.");
  return { ...decoded[0], clientConfig: clientConfig(trust) };
}
