/**
 * Trust-on-first-use pinning of the people you talk to (GRYT-726). There is no automatic
 * re-pin, and both halves are compared: a restored seed and a substituted key look alike.
 */

import { base64Url } from "./base64";
import {
  type VerifiedDmKeyBinding,
  verifyDmKeyBinding,
} from "./dm-key-binding";
import type { TrustPersonKey } from "./mls-authentication";
import { type VerifiedPersonKeyBinding, verifyPersonKeyBinding } from "./mls-person-key";
import type { IdentityScope } from "./scope";

/**
 * Synchronous on purpose: an async store would make every read here async and ripple into a
 * member list that is drawn synchronously.
 */
export interface PeerPinStore {
  read(): Record<string, PeerPin>;
  write(pins: Record<string, PeerPin>): void;
}

/** Shared so the two clients do not pick different storage keys. */
export const PEER_PINS_KEY = "peerDmKeyPins";

export interface PeerPin {
  /** The identity key that signed the binding, as a JWK thumbprint. */
  thumbprint: string;
  /** The DM public key it vouched for, base64url. */
  dmPublicKey: string;
  /** Their MLS person key, base64url, bound by the same identity. Absent until one is seen. */
  personPublicKey?: string;
  firstSeenAt: number;
  lastSeenAt: number;
  /**
   * When these keys were compared out of band (GRYT-730). Dropped when the identity or DM key
   * moves; kept when a person key is first recorded, since the compared identity signed it.
   */
  comparedAt?: number;
  /** When the DM key first proved itself for this member (GRYT-2692). A later legacy binding is refused. */
  dmProvenAt?: number;
  /** The same for the person key (GRYT-2689). Dropped along with `personPublicKey`. */
  personProvenAt?: number;
}

export type PeerKeyDecision =
  /** They have published nothing. Nothing to encrypt to, and nothing wrong. */
  | { kind: "none" }
  /**
   * Something arrived and did not check out. Not the same as a changed key —
   * this is broken rather than plausible, and it never becomes a pin.
   */
  | { kind: "unusable"; reason: string; /** Who held this key first, when that is why. */ heldBy?: string }
  /** Proven, but another pinned row here proved the same key. Neither is used; warn about both. */
  | { kind: "conflict"; reason: string; conflictWith: string; verified: VerifiedDmKeyBinding }
  /** Nobody pinned yet. The caller pins this and carries on; with `movedFrom`, by moving that member's pin here. */
  | { kind: "first"; verified: VerifiedDmKeyBinding; movedFrom?: string }
  /** The same person and the same keys as last time. */
  | { kind: "known"; verified: VerifiedDmKeyBinding; pin: PeerPin }
  /**
   * Different from what was pinned. Refuse and let somebody decide. Separate flags: a new
   * identity key is a different account, a new DM key is usually a restored seed.
   */
  | {
      kind: "changed";
      pin: PeerPin;
      verified: VerifiedDmKeyBinding;
      changedIdentity: boolean;
      changedKey: boolean;
    };

/**
 * One pin per server and member. The scope is redundant for uniqueness; it is
 * in the key so that forgetting a server forgets the people on it.
 */
function pinKey(scope: IdentityScope, memberId: string): string {
  return `${scope} ${memberId}`;
}

/** Another member whose pin on this server holds `key` as proven, or null. Against a proven pin, only one held as long counts. */
export function provenForAnother(
  store: PeerPinStore,
  scope: IdentityScope,
  memberId: string,
  field: "dm" | "person",
  key: string,
): string | null {
  const own = pinKey(scope, memberId);
  const pins = store.read();
  const holds = (pin: PeerPin | undefined) =>
    field === "dm" ? pin?.dmPublicKey === key && pin.dmProvenAt !== undefined : pin?.personPublicKey === key && pin.personProvenAt !== undefined;
  const mine = holds(pins[own]) ? pins[own].firstSeenAt : Infinity;
  const found = Object.entries(pins).find(([id, pin]) => id !== own && id.startsWith(`${scope} `) && holds(pin) && pin.firstSeenAt <= mine);
  return found ? found[0].slice(scope.length + 1) : null;
}

const CONFLICT = "Another member here proved this same key at the same time, so it's used for neither.";
const SEEN_FIRST = "Another member here proved this key first, so it stays theirs.";

/**
 * How a proven key stands against other members pinned with it. The row that has held it longest wins and
 * a newer claim is refused; rows first seen in the same pass (`now`) are a conflict, used for neither.
 */
function againstOthers(store: PeerPinStore, scope: IdentityScope, memberId: string, field: "dm" | "person", key: string, now: number) {
  const since = (pin: PeerPin | undefined) => ((field === "dm" ? pin?.dmPublicKey : pin?.personPublicKey) === key ? pin?.firstSeenAt : undefined);
  const proven = (pin: PeerPin) => (field === "dm" ? pin.dmProvenAt : pin.personProvenAt) !== undefined;
  const own = pinKey(scope, memberId);
  const pins = store.read();
  const mine = since(pins[own]) ?? now;
  // Only proven holders count: a proven claim outranks a legacy pin, however old.
  const others = Object.entries(pins)
    .filter(([id, pin]) => id !== own && id.startsWith(`${scope} `) && since(pin) !== undefined && proven(pin))
    .map(([id, pin]) => ({ id: id.slice(scope.length + 1), at: since(pin) as number }))
    .sort((a, b) => a.at - b.at);
  const oldest = others[0];
  if (!oldest || mine < oldest.at) return null;
  if (mine > oldest.at) return { kind: "unusable" as const, reason: SEEN_FIRST, heldBy: oldest.id };
  return { kind: "conflict" as const, reason: CONFLICT, conflictWith: oldest.id };
}

export function listPeerPins(store: PeerPinStore): Record<string, PeerPin> {
  return store.read();
}

export function getPeerPin(
  store: PeerPinStore,
  scope: IdentityScope,
  memberId: string,
): PeerPin | null {
  return store.read()[pinKey(scope, memberId)] ?? null;
}

/**
 * Record what this member's keys are, from here on. Called on `first`, and on `changed` only
 * after somebody has said to. Nothing calls it on `changed` by itself.
 */
export function pinPeerKey(
  store: PeerPinStore,
  scope: IdentityScope,
  memberId: string,
  verified: VerifiedDmKeyBinding,
  now = Date.now(),
): PeerPin {
  const pins = store.read();
  const key = pinKey(scope, memberId);
  const existing = pins[key];

  const sameKeys =
    existing?.thumbprint === verified.identityThumbprint &&
    existing?.dmPublicKey === base64Url(verified.dmPublicKey);

  const pin: PeerPin = {
    thumbprint: verified.identityThumbprint,
    dmPublicKey: base64Url(verified.dmPublicKey),
    // Kept across a deliberate re-pin, so "known since" stays true to when this
    // person was first seen rather than to when they last changed devices.
    firstSeenAt: existing?.firstSeenAt ?? now,
    lastSeenAt: now,
    // Dropped the moment either key moves: a card still saying "verified"
    // against keys nobody compared is worse than one that never said it.
    comparedAt: sameKeys ? existing?.comparedAt : undefined,
  };
  const dmProvenAt = sameKeys ? existing?.dmProvenAt : undefined;
  if (verified.proven || dmProvenAt !== undefined) pin.dmProvenAt = dmProvenAt ?? now;
  // A deliberate re-pin starts the person key over too; the next binding is recorded fresh.
  if (sameKeys && existing?.personPublicKey) {
    pin.personPublicKey = existing.personPublicKey;
    if (existing.personProvenAt !== undefined) pin.personProvenAt = existing.personProvenAt;
  }

  pins[key] = pin;
  store.write(pins);
  return pin;
}

/**
 * Record that these keys were read out and matched (GRYT-730). Takes the keys and refuses if
 * they are not the pinned ones: a member list can land mid-comparison.
 */
export function markPeerCompared(
  store: PeerPinStore,
  scope: IdentityScope,
  memberId: string,
  keys: { thumbprint: string; dmPublicKey: string; personPublicKey?: string },
  now = Date.now(),
): boolean {
  const pins = store.read();
  const key = pinKey(scope, memberId);
  const pin = pins[key];

  if (
    !pin ||
    pin.thumbprint !== keys.thumbprint ||
    pin.dmPublicKey !== keys.dmPublicKey ||
    (pin.personPublicKey ?? null) !== (keys.personPublicKey ?? null)
  ) {
    return false;
  }

  pins[key] = { ...pin, comparedAt: now };
  store.write(pins);
  return true;
}

/** Move a member's pin to the row they moved to, keeping when it was first seen, proven and compared. */
export function movePeerPin(store: PeerPinStore, scope: IdentityScope, from: string, to: string): void {
  const pins = store.read();
  const pin = pins[pinKey(scope, from)];
  if (!pin) return;
  pins[pinKey(scope, to)] = pin;
  delete pins[pinKey(scope, from)];
  store.write(pins);
}

/** Forget one, which is what accepting a change amounts to before re-pinning. */
export function forgetPeerPin(
  store: PeerPinStore,
  scope: IdentityScope,
  memberId: string,
): void {
  const pins = store.read();
  delete pins[pinKey(scope, memberId)];
  store.write(pins);
}

/** Forget everybody on one server, for a server being left. */
export function forgetPeerPinsForScope(
  store: PeerPinStore,
  scope: IdentityScope,
): void {
  const pins = store.read();
  const prefix = `${scope} `;
  for (const key of Object.keys(pins)) {
    if (key.startsWith(prefix)) delete pins[key];
  }
  store.write(pins);
}

/**
 * What to do about the binding this member list carried. Writes nothing, even on `first`:
 * pinning as a side effect would make `first` mean "since the last render".
 */
export async function evaluatePeerKey({
  store,
  scope,
  memberId,
  binding,
  now = Date.now(),
}: {
  /** When this member list is evaluated; rows first seen in the same pass share it. */
  now?: number;
  /** Where pins live. See {@link PeerPinStore}. */
  store: PeerPinStore;
  scope: IdentityScope;
  memberId: string;
  /** Straight off the member list. Null when they have published nothing. */
  binding: string | null | undefined;
}): Promise<PeerKeyDecision> {
  if (!binding) return { kind: "none" };

  let verified: VerifiedDmKeyBinding;
  try {
    verified = await verifyDmKeyBinding(binding, scope, memberId);
  } catch (error) {
    return {
      kind: "unusable",
      reason: error instanceof Error ? error.message : String(error),
    };
  }

  const pin = getPeerPin(store, scope, memberId);
  const refused = verified.proven ? null : legacyRefusal(store, scope, memberId, pin?.dmProvenAt, "dm", base64Url(verified.dmPublicKey));
  if (refused) return { kind: "unusable", reason: refused };
  const moved = !pin && verified.proven && verified.prev !== undefined && verified.prev !== memberId ? getPeerPin(store, scope, verified.prev) : null;
  // The key holder signed `prev`: their pin moves here rather than reading as a claim on it.
  if (moved && moved.thumbprint === verified.identityThumbprint && moved.dmPublicKey === base64Url(verified.dmPublicKey)) {
    return { kind: "first", verified, movedFrom: verified.prev };
  }
  const against = verified.proven ? againstOthers(store, scope, memberId, "dm", base64Url(verified.dmPublicKey), now) : null;
  if (against) return against.kind === "conflict" ? { ...against, verified } : against;
  if (!pin) return { kind: "first", verified };

  const changedIdentity = pin.thumbprint !== verified.identityThumbprint;
  const changedKey = pin.dmPublicKey !== base64Url(verified.dmPublicKey);

  if (changedIdentity || changedKey) {
    return { kind: "changed", pin, verified, changedIdentity, changedKey };
  }

  return { kind: "known", verified, pin };
}

/** Why a legacy binding is refused (GRYT-2689, GRYT-2692), or null when it's still accepted. */
function legacyRefusal(
  store: PeerPinStore,
  scope: IdentityScope,
  memberId: string,
  provenAt: number | undefined,
  field: "dm" | "person",
  key: string,
): string | null {
  if (provenAt !== undefined) return "This member proved this key before, and this binding doesn't.";
  if (provenForAnother(store, scope, memberId, field, key)) return "Another member here has proved this key as theirs.";
  return null;
}

export type PersonKeyDecision =
  /** They have published no person key. */
  | { kind: "none" }
  /** A binding that doesn't check out. It never becomes part of a pin. */
  | { kind: "unusable"; reason: string; /** Who held this key first, when that is why. */ heldBy?: string }
  /** Proven, but another pinned row here proved the same person key. Like the DM key's `conflict`. */
  | { kind: "conflict"; reason: string; conflictWith: string; verified: VerifiedPersonKeyBinding }
  /** No pin for this member yet, so nothing to check who signed it against. Pin the DM key first. */
  | { kind: "unpinned"; verified: VerifiedPersonKeyBinding }
  /** Signed by the pinned identity, and no person key recorded yet. The caller records it. */
  | { kind: "first"; verified: VerifiedPersonKeyBinding; pin: PeerPin }
  | { kind: "known"; verified: VerifiedPersonKeyBinding; pin: PeerPin }
  /** A different signer or a different person key from the pin. Refused, like a changed DM key. */
  | {
      kind: "changed";
      verified: VerifiedPersonKeyBinding;
      pin: PeerPin;
      changedIdentity: boolean;
      changedKey: boolean;
    };

/** What to do about a member's person key binding. Writes nothing, like `evaluatePeerKey`. */
export async function evaluatePersonKey({
  store,
  scope,
  memberId,
  binding,
  now = Date.now(),
}: {
  /** As for `evaluatePeerKey`. */
  now?: number;
  store: PeerPinStore;
  scope: IdentityScope;
  memberId: string;
  binding: string | null | undefined;
}): Promise<PersonKeyDecision> {
  if (!binding) return { kind: "none" };

  let verified: VerifiedPersonKeyBinding;
  try {
    verified = await verifyPersonKeyBinding(binding, scope, memberId);
  } catch (error) {
    return { kind: "unusable", reason: error instanceof Error ? error.message : String(error) };
  }

  const pin = getPeerPin(store, scope, memberId);
  const presented = base64Url(verified.personPublicKey);
  const refused = verified.proven ? null : legacyRefusal(store, scope, memberId, pin?.personProvenAt, "person", presented);
  if (refused) return { kind: "unusable", reason: refused };
  const against = verified.proven ? againstOthers(store, scope, memberId, "person", presented, now) : null;
  if (against) return against.kind === "conflict" ? { ...against, verified } : against;
  if (!pin) return { kind: "unpinned", verified };

  const changedIdentity = pin.thumbprint !== verified.identityThumbprint;
  const changedKey = pin.personPublicKey !== undefined && pin.personPublicKey !== base64Url(verified.personPublicKey);
  if (changedIdentity || changedKey) return { kind: "changed", verified, pin, changedIdentity, changedKey };
  return pin.personPublicKey === undefined ? { kind: "first", verified, pin } : { kind: "known", verified, pin };
}

/**
 * Record a person key on an existing pin, or mark the recorded one proven. Null unless the pin's
 * identity signed it, it's the same key, and a proven one isn't downgraded.
 */
export function pinPersonKey(
  store: PeerPinStore,
  scope: IdentityScope,
  memberId: string,
  verified: VerifiedPersonKeyBinding,
  now = Date.now(),
): PeerPin | null {
  const pins = store.read();
  const key = pinKey(scope, memberId);
  const existing = pins[key];
  const personPublicKey = base64Url(verified.personPublicKey);
  if (!existing || verified.scope !== scope || existing.thumbprint !== verified.identityThumbprint) return null;
  if (existing.personPublicKey !== undefined && existing.personPublicKey !== personPublicKey) return null;
  if (existing.personProvenAt !== undefined && !verified.proven) return null;

  const pin: PeerPin = { ...existing, personPublicKey, lastSeenAt: now };
  if (verified.proven) pin.personProvenAt = existing.personProvenAt ?? now;
  pins[key] = pin;
  store.write(pins);
  return pin;
}

/**
 * The `trustPersonKey` for one conversation: a person key that is yours or pinned for exactly one of
 * `memberIds`, like core's `personOf`. Reads the pins on every call, so a later pin counts from then.
 */
export function trustPinnedPersonKeys({
  store,
  scope,
  memberIds,
  ownPersonKey,
  requireProof = false,
}: {
  store: PeerPinStore;
  scope: IdentityScope;
  memberIds: readonly string[];
  /** From `derivePersonKeyPair`, public half. Your other devices carry it. */
  ownPersonKey: Uint8Array;
  /** Only person keys proven for that member (GRYT-2689). Off until legacy bindings are gone. */
  requireProof?: boolean;
}): TrustPersonKey {
  const own = base64Url(ownPersonKey);
  return (certificate) => {
    if (certificate.scope !== scope) return false;
    const presented = base64Url(certificate.personPublicKey);
    const holders = [...new Set(memberIds)].filter((id) => {
      const pin = getPeerPin(store, scope, id);
      return pin?.personPublicKey === presented && (!requireProof || pin.personProvenAt !== undefined) &&
        !provenForAnother(store, scope, id, "person", presented);
    });
    return holders.length + (presented === own ? 1 : 0) === 1;
  };
}
