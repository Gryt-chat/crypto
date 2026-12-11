/**
 * Saying that a DM key and an identity key belong to the same person (GRYT-720). It proves
 * the identity key chose this DM key, not whose identity key it is — pin the thumbprint.
 */

import { x25519 } from "@noble/curves/ed25519.js";
import { p256 } from "@noble/curves/nist.js";
import { sha256 } from "@noble/hashes/sha2.js";

import { base64Url, base64UrlDecode } from "./base64";
import { bindingPopMessage, checkPop, DM_POP_CONTEXT, xeddsaSign, xeddsaVerify } from "./binding-pop";
import { asIdentityScope, type IdentityScope } from "./scope";
import { jwkThumbprint } from "./thumbprint";

/**
 * The `iss` a binding carries: constant rather than the signer's id, because a binding is
 * not addressed to a server. A JWT on this path saying something else is refused.
 */
const BINDING_ISSUER = "gryt:dm-key";

export interface VerifiedDmKeyBinding {
  /** The X25519 public key, raw bytes, once the signature has been checked. */
  dmPublicKey: Uint8Array<ArrayBuffer>;
  /**
   * The identity key that signed this, as a JWK thumbprint. This is the thing to pin:
   * everything else here is a statement by whoever holds that key.
   */
  identityThumbprint: string;
  /** The scope the binding claims, already checked against the expected one. */
  scope: IdentityScope;
  /** When it was signed, seconds since the epoch. */
  signedAt: number;
  /** The DM key signed `sub` and `pop` (XEdDSA) for the member id it was verified for. */
  proven?: boolean;
  /** With `proven`: the member id this key says it moved from here. */
  prev?: string;
}

/** A platform's ES256 check over the raw message, such as CryptoKit's. Null means it can't answer, and noble does. */
export type P256Verify = (publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array) => boolean | null;

let platformP256: P256Verify | null = null;

/** Noble's p256 check costs ~25 ms on Hermes and every member's two bindings need one, so a phone hands it to the OS. */
export function setBindingSignatureVerifier(verify: P256Verify | null): void {
  platformP256 = verify;
}

/**
 * ES256 over `message`, with `r || s` raw and high `s` allowed. A platform "valid" is the same check;
 * a platform "invalid" goes to noble, so every client still accepts the same set.
 */
export function es256Valid(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  if (platformP256?.(publicKey, message, signature) === true) return true;
  // Noble refuses high `s` by default; about half of honest ES256 signatures have one.
  return p256.verify(signature, sha256(message), publicKey, { prehash: false, lowS: false });
}

/** A JWK's public point as `0x04 || x || y`, which the curve library takes. */
function jwkToPoint(jwk: Record<string, unknown>): Uint8Array<ArrayBuffer> {
  if (jwk.kty !== "EC" || jwk.crv !== "P-256") {
    throw new Error("A DM key binding is signed with a P-256 key.");
  }
  if (typeof jwk.x !== "string" || typeof jwk.y !== "string") {
    throw new Error("That DM key binding's key has no coordinates.");
  }

  const x = base64UrlDecode(jwk.x);
  const y = base64UrlDecode(jwk.y);
  if (x.length !== 32 || y.length !== 32) {
    throw new Error("A P-256 coordinate is 32 bytes.");
  }

  const point = new Uint8Array(65);
  point[0] = 0x04;
  point.set(x, 1);
  point.set(y, 33);
  return point as Uint8Array<ArrayBuffer>;
}

function utf8(value: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(value) as Uint8Array<ArrayBuffer>;
}

/**
 * Sign the statement. No expiry: the DM key does not roll, and one a client cannot renew
 * offline would make old messages unreadable for no reason to do with keys.
 */
export async function signDmKeyBinding({
  dmPublicKey,
  scope,
  identityPrivateKey,
  identityPublicJwk,
  serverUserId,
  dmPrivateKey,
  previousServerUserId,
  now = Math.floor(Date.now() / 1000),
}: {
  dmPublicKey: Uint8Array;
  scope: IdentityScope;
  /**
   * A `CryptoKey`, or a function that signs bytes. Two shapes because the
   * desktop has a WebCrypto handle and React Native has raw bytes (GRYT-733).
   */
  identityPrivateKey: CryptoKey | ((bytes: Uint8Array) => Promise<Uint8Array>);
  /** Rides in the header, so a verifier that has never seen it can check. */
  identityPublicJwk: JsonWebKey;
  /** Your member id on this server. With `dmPrivateKey`, adds the proof (`sub`, `pop`). */
  serverUserId?: string;
  dmPrivateKey?: Uint8Array;
  /** The member id this key moved from here, signed into the proof so only the key holder can say so. */
  previousServerUserId?: string;
  now?: number;
}): Promise<string> {
  const header = {
    alg: "ES256",
    typ: "JWT",
    jwk: identityPublicJwk,
  };
  const payload: Record<string, unknown> = {
    iss: BINDING_ISSUER,
    scope,
    dm: base64Url(dmPublicKey),
    iat: now,
  };
  if ((serverUserId === undefined) !== (dmPrivateKey === undefined)) {
    throw new Error("A proven DM key binding needs both the member id and the DM key.");
  }
  if (serverUserId !== undefined && dmPrivateKey !== undefined) {
    if (base64Url(x25519.getPublicKey(dmPrivateKey)) !== base64Url(dmPublicKey)) {
      throw new Error("That private key is not the DM key being bound.");
    }
    const message = bindingPopMessage(DM_POP_CONTEXT, scope, serverUserId, jwkThumbprint(identityPublicJwk), now, previousServerUserId);
    payload.sub = serverUserId;
    if (previousServerUserId !== undefined) payload.prev = previousServerUserId;
    payload.pop = base64Url(xeddsaSign(dmPrivateKey, message));
  }

  const signingInput = `${base64Url(utf8(JSON.stringify(header)))}.${base64Url(
    utf8(JSON.stringify(payload)),
  )}`;

  const bytes = utf8(signingInput);
  const signature =
    typeof identityPrivateKey === "function"
      ? await identityPrivateKey(bytes)
      : new Uint8Array(
          await crypto.subtle.sign(
            { name: "ECDSA", hash: "SHA-256" },
            identityPrivateKey,
            bytes,
          ),
        );

  return `${signingInput}.${base64Url(signature)}`;
}

/**
 * Check a binding, throwing on anything wrong, including a `sub` other than `memberId`.
 * `expectedScope` stops replay from another server. `proven` needs `memberId`.
 */
export async function verifyDmKeyBinding(
  binding: string,
  expectedScope: IdentityScope,
  memberId?: string,
): Promise<VerifiedDmKeyBinding> {
  const parts = binding.split(".");
  if (parts.length !== 3) {
    throw new Error("A DM key binding is a compact JWT with three parts.");
  }

  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(new TextDecoder().decode(base64UrlDecode(parts[0])));
    payload = JSON.parse(new TextDecoder().decode(base64UrlDecode(parts[1])));
  } catch {
    throw new Error("That DM key binding is not readable.");
  }

  // Pinned, not read off the header: `alg: "none"` and its softer variants all
  // start with taking the algorithm from the attacker.
  if (header.alg !== "ES256" || header.typ !== "JWT") {
    throw new Error("A DM key binding is ES256, and this one says otherwise.");
  }

  const jwk = header.jwk;
  if (!jwk || typeof jwk !== "object") {
    throw new Error("That DM key binding carries no key to check it with.");
  }
  if ((jwk as Record<string, unknown>).d !== undefined) {
    throw new Error("That DM key binding carries private key material.");
  }

  if (payload.iss !== BINDING_ISSUER) {
    throw new Error(`A DM key binding is issued by ${BINDING_ISSUER}.`);
  }
  if (payload.scope !== expectedScope) {
    // Replay from another server. The binding is perfectly valid there.
    throw new Error("That DM key binding was signed for a different server.");
  }
  if (typeof payload.dm !== "string" || typeof payload.iat !== "number") {
    throw new Error("That DM key binding is missing a key or a time.");
  }

  /*
   * Curve library, not `crypto.subtle`, which React Native lacks (GRYT-733). Same bytes:
   * ES256 is P-256 over SHA-256 with a raw 64-byte `r || s`.
   */
  const publicKey = jwkToPoint(jwk as Record<string, unknown>);
  const signature = base64UrlDecode(parts[2]);
  if (signature.length !== 64) {
    throw new Error("A DM key binding's signature is 64 bytes.");
  }

  const ok = es256Valid(publicKey, utf8(`${parts[0]}.${parts[1]}`), signature);
  if (!ok) {
    throw new Error("That DM key binding's signature does not check out.");
  }

  const dmPublicKey = base64UrlDecode(payload.dm);
  // X25519 public keys are 32 bytes; the curve library would otherwise be the
  // place that found out.
  if (dmPublicKey.length !== 32) {
    throw new Error(
      `A DM public key is 32 bytes, and this one is ${dmPublicKey.length}.`,
    );
  }

  const identityThumbprint = jwkThumbprint(jwk as JsonWebKey);
  const proven = checkPop(
    payload,
    DM_POP_CONTEXT,
    identityThumbprint,
    (message, signature) => xeddsaVerify(dmPublicKey, message, signature),
    memberId,
  );

  return {
    dmPublicKey,
    identityThumbprint,
    scope: asIdentityScope(payload.scope as string),
    signedAt: payload.iat,
    proven,
    ...(proven && typeof payload.prev === "string" ? { prev: payload.prev } : {}),
  };
}
