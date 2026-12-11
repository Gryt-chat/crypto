/**
 * Proof of possession for the two key bindings (GRYT-2689, GRYT-2692): the bound key itself
 * signs which member, server and identity it belongs to. Byte layout is shared with GrytRS.
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { sha512 } from "@noble/hashes/sha2.js";
import { randomBytes } from "@noble/hashes/utils.js";

import { base64UrlDecode } from "./base64";

const { Point } = ed25519;
const { Fp, Fn } = Point;

export const PERSON_POP_CONTEXT = "gryt-mls-person-pop-v1";
export const DM_POP_CONTEXT = "gryt-dm-key-pop-v1";

function concat(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((sum, p) => sum + p.length, 0));
  let offset = 0;
  for (const p of parts) {
    out.set(p, offset);
    offset += p.length;
  }
  return out;
}

function prefixed(value: string, lengthBytes: 1 | 2, what: string): Uint8Array {
  const bytes = new TextEncoder().encode(value);
  if (bytes.length === 0 || bytes.length >= 1 << (8 * lengthBytes)) throw new Error(`A binding's ${what} is empty or too long.`);
  const length = lengthBytes === 1 ? [bytes.length] : [bytes.length >>> 8, bytes.length & 0xff];
  return concat(new Uint8Array(length), bytes);
}

/** context || u16 scope || u16 sub || u8 thumbprint || u64 iat. Big-endian, UTF-8, no padding. */
export function bindingPopMessage(context: string, scope: string, sub: string, thumbprint: string, iat: number, prev?: string): Uint8Array {
  if (!Number.isSafeInteger(iat) || iat < 0) throw new Error("A binding's time is a whole number of seconds.");
  const time = new Uint8Array(8);
  new DataView(time.buffer).setBigUint64(0, BigInt(iat));
  return concat(
    new TextEncoder().encode(context),
    prefixed(scope, 2, "scope"),
    prefixed(sub, 2, "member id"),
    prefixed(thumbprint, 1, "thumbprint"),
    time,
    // Only when the member moved rows; absent, the bytes are what they were before `prev`.
    prev === undefined ? new Uint8Array(0) : prefixed(prev, 2, "previous member id"),
  );
}

function leToInt(bytes: Uint8Array): bigint {
  let n = 0n;
  for (let i = bytes.length - 1; i >= 0; i--) n = (n << 8n) | BigInt(bytes[i]);
  return n;
}

/** The spec's hash1 prefix: 2^256 - 2, little-endian. */
const HASH1_PREFIX = Uint8Array.from({ length: 32 }, (_, i) => (i === 0 ? 0xfe : 0xff));

/**
 * XEdDSA (signal.org/docs/specifications/xeddsa): an Ed25519 signature made with an X25519 key.
 * `random` is the spec's Z; only test vectors fix it.
 */
export function xeddsaSign(x25519PrivateKey: Uint8Array, message: Uint8Array, random: Uint8Array = randomBytes(64)): Uint8Array {
  if (x25519PrivateKey.length !== 32 || random.length !== 64) throw new Error("XEdDSA takes a 32-byte key and 64 random bytes.");
  const clamped = Uint8Array.from(x25519PrivateKey);
  clamped[0] &= 248;
  clamped[31] &= 127;
  clamped[31] |= 64;
  const k = Fn.create(leToInt(clamped));
  const publicKey = Point.BASE.multiply(k).toBytes();
  const a = publicKey[31] & 0x80 ? Fn.neg(k) : k;
  publicKey[31] &= 0x7f;

  const r = Fn.create(leToInt(sha512(concat(HASH1_PREFIX, Fn.toBytes(a), message, random))));
  const R = Point.BASE.multiply(r).toBytes();
  const h = Fn.create(leToInt(sha512(concat(R, publicKey, message))));
  return concat(R, Fn.toBytes(Fn.add(r, Fn.mul(h, a))));
}

/**
 * Ed25519, cofactorless and strict like dalek's `verify_strict`: canonical S, no small-order A or R,
 * and sB - kA has to encode to R's exact bytes. Noble's own check is cofactored, so GrytRS would differ.
 */
export function ed25519VerifyStrict(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (publicKey.length !== 32 || signature.length !== 64) return false;
  const rBytes = signature.subarray(0, 32);
  const s = leToInt(signature.subarray(32));
  if (s >= Fn.ORDER) return false;
  let A, R;
  try {
    A = Point.fromBytes(publicKey, false);
    R = Point.fromBytes(rBytes, false);
  } catch {
    return false;
  }
  if (A.isSmallOrder() || R.isSmallOrder()) return false;
  const k = Fn.create(leToInt(sha512(concat(rBytes, publicKey, message))));
  const check = Point.BASE.multiplyUnsafe(s).subtract(A.multiplyUnsafe(k)).toBytes();
  return check.every((byte, i) => byte === rBytes[i]);
}

/** The X25519 key's Edwards form with the sign bit clear, then `ed25519VerifyStrict`. */
export function xeddsaVerify(x25519PublicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (x25519PublicKey.length !== 32 || signature.length !== 64) return false;
  const u = leToInt(x25519PublicKey);
  if (u >= Fp.ORDER || u === Fp.ORDER - 1n) return false;
  const y = Fp.div(Fp.sub(u, 1n), Fp.add(u, 1n));
  return ed25519VerifyStrict(Fp.toBytes(y), message, signature);
}

/**
 * Checks a v2 payload's `sub` and `pop`, throwing on half of one or a bad one. True only when it
 * proves the key for `memberId`; a legacy payload, with neither, is false. */
export function checkPop(
  payload: Record<string, unknown>,
  context: string,
  thumbprint: string,
  verify: (message: Uint8Array, signature: Uint8Array) => boolean,
  memberId: string | undefined,
): boolean {
  if (payload.sub === undefined && payload.pop === undefined) return false;
  if (typeof payload.sub !== "string" || typeof payload.pop !== "string") {
    throw new Error("That binding names a member without a proof, or the other way round.");
  }
  if (memberId !== undefined && payload.sub !== memberId) throw new Error("That binding was signed for a different member.");
  if (payload.prev !== undefined && typeof payload.prev !== "string") throw new Error("That binding's previous member id isn't text.");
  const message = bindingPopMessage(context, payload.scope as string, payload.sub, thumbprint, payload.iat as number, payload.prev);
  if (!verify(message, base64UrlDecode(payload.pop))) throw new Error("That binding's proof of possession does not check out.");
  return memberId !== undefined;
}
