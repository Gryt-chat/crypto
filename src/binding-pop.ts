/**
 * Proof of possession for the key bindings (GRYT-2689): the bound key itself
 * signs which member, server and identity it belongs to. Byte layout is shared with GrytRS.
 */

import { base64UrlDecode } from "./base64";

export const PERSON_POP_CONTEXT = "gryt-mls-person-pop-v1";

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
export function bindingPopMessage(context: string, scope: string, sub: string, thumbprint: string, iat: number): Uint8Array {
  if (!Number.isSafeInteger(iat) || iat < 0) throw new Error("A binding's time is a whole number of seconds.");
  const time = new Uint8Array(8);
  new DataView(time.buffer).setBigUint64(0, BigInt(iat));
  return concat(
    new TextEncoder().encode(context),
    prefixed(scope, 2, "scope"),
    prefixed(sub, 2, "member id"),
    prefixed(thumbprint, 1, "thumbprint"),
    time,
  );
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
  const message = bindingPopMessage(context, payload.scope as string, payload.sub, thumbprint, payload.iat as number);
  if (!verify(message, base64UrlDecode(payload.pop))) throw new Error("That binding's proof of possession does not check out.");
  return memberId !== undefined;
}
