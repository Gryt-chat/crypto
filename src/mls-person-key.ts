/**
 * The person key: Ed25519, one per server, from the seed, and the same on all your devices.
 * It signs your device certificates and never goes into an MLS tree (mls-design.md, 1).
 */

import { ed25519 } from "@noble/curves/ed25519.js";
import { hkdf } from "@noble/hashes/hkdf.js";
import { sha256 } from "@noble/hashes/sha2.js";

import { base64Url, base64UrlDecode } from "./base64";
import { bindingPopMessage, checkPop, ed25519VerifyStrict, PERSON_POP_CONTEXT } from "./binding-pop";
import { es256Valid } from "./dm-key-binding";
import { asIdentityScope, type IdentityScope } from "./scope";
import { assertUsableSeed } from "./seed-words";
import { jwkThumbprint } from "./thumbprint";

/** Its own label, so no other key shares these bytes. Changing it changes every person key. */
const DERIVATION_SALT = "gryt-mls-person-v1";

/** The binding's `iss`. A DM key binding can't be passed off as one of these, or back. */
const BINDING_ISSUER = "gryt:mls-person-key";

export interface PersonKeyPair {
  /** The 32-byte Ed25519 seed. Never leaves the device, and can always be derived again. */
  privateKey: Uint8Array;
  publicKey: Uint8Array;
}

export interface VerifiedPersonKeyBinding {
  personPublicKey: Uint8Array<ArrayBuffer>;
  /** The identity key that signed it, as a JWK thumbprint. This is what gets pinned. */
  identityThumbprint: string;
  scope: IdentityScope;
  /** Seconds since the epoch. */
  signedAt: number;
  /** The person key signed `sub` and `pop` for the member id it was verified for. */
  proven?: boolean;
  /** With `proven`: the member id this key says it moved from here. */
  prev?: string;
}

function utf8(value: string): Uint8Array<ArrayBuffer> {
  return new TextEncoder().encode(value) as Uint8Array<ArrayBuffer>;
}

/** Deterministic, like `deriveDmKeyPair`: the 24 words give back the same person on each server. */
export function derivePersonKeyPair(seed: Uint8Array, scope: IdentityScope): PersonKeyPair {
  assertUsableSeed(seed);
  const privateKey = hkdf(sha256, seed, utf8(DERIVATION_SALT), utf8(scope), 32);
  return { privateKey, publicKey: ed25519.getPublicKey(privateKey) };
}

/** The identity you joined with says the person key is yours. No expiry, like the DM binding. */
export async function signPersonKeyBinding({
  personPublicKey,
  scope,
  identityPrivateKey,
  identityPublicJwk,
  serverUserId,
  personPrivateKey,
  previousServerUserId,
  now = Math.floor(Date.now() / 1000),
}: {
  personPublicKey: Uint8Array;
  scope: IdentityScope;
  /** A WebCrypto key on the desktop, a signing function on React Native. */
  identityPrivateKey: CryptoKey | ((bytes: Uint8Array) => Promise<Uint8Array>);
  identityPublicJwk: JsonWebKey;
  /** Your member id on this server. With `personPrivateKey`, adds the proof (`sub`, `pop`). */
  serverUserId?: string;
  personPrivateKey?: Uint8Array;
  /** The member id this key moved from here, signed into the proof so only the key holder can say so. */
  previousServerUserId?: string;
  now?: number;
}): Promise<string> {
  if (personPublicKey.length !== 32) throw new Error("A person key is 32 bytes.");
  const header = { alg: "ES256", typ: "JWT", jwk: identityPublicJwk };
  const payload: Record<string, unknown> = { iss: BINDING_ISSUER, scope, person: base64Url(personPublicKey), iat: now };
  if ((serverUserId === undefined) !== (personPrivateKey === undefined)) {
    throw new Error("A proven person key binding needs both the member id and the person key.");
  }
  if (serverUserId !== undefined && personPrivateKey !== undefined) {
    if (base64Url(ed25519.getPublicKey(personPrivateKey)) !== base64Url(personPublicKey)) {
      throw new Error("That private key is not the person key being bound.");
    }
    const message = bindingPopMessage(PERSON_POP_CONTEXT, scope, serverUserId, jwkThumbprint(identityPublicJwk), now, previousServerUserId);
    payload.sub = serverUserId;
    if (previousServerUserId !== undefined) payload.prev = previousServerUserId;
    payload.pop = base64Url(ed25519.sign(message, personPrivateKey));
  }
  const signingInput = `${base64Url(utf8(JSON.stringify(header)))}.${base64Url(
    utf8(JSON.stringify(payload)),
  )}`;

  const bytes = utf8(signingInput);
  const signature =
    typeof identityPrivateKey === "function"
      ? await identityPrivateKey(bytes)
      : new Uint8Array(
          await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, identityPrivateKey, bytes),
        );
  return `${signingInput}.${base64Url(signature)}`;
}

/**
 * The same checks as `verifyDmKeyBinding`, under a different issuer. Throws on anything wrong,
 * including a `sub` other than `memberId`. `proven` needs `memberId`.
 */
export async function verifyPersonKeyBinding(
  binding: string,
  expectedScope: IdentityScope,
  memberId?: string,
): Promise<VerifiedPersonKeyBinding> {
  const parts = binding.split(".");
  if (parts.length !== 3) throw new Error("A person key binding is a compact JWT with three parts.");

  let header: Record<string, unknown>;
  let payload: Record<string, unknown>;
  try {
    header = JSON.parse(new TextDecoder().decode(base64UrlDecode(parts[0])));
    payload = JSON.parse(new TextDecoder().decode(base64UrlDecode(parts[1])));
  } catch {
    throw new Error("That person key binding is not readable.");
  }

  if (header.alg !== "ES256" || header.typ !== "JWT") {
    throw new Error("A person key binding is ES256, and this one says otherwise.");
  }
  const jwk = header.jwk as Record<string, unknown> | undefined;
  if (!jwk || typeof jwk !== "object") throw new Error("That person key binding carries no key.");
  if (jwk.d !== undefined) throw new Error("That person key binding carries private key material.");
  if (jwk.kty !== "EC" || jwk.crv !== "P-256" || typeof jwk.x !== "string" || typeof jwk.y !== "string") {
    throw new Error("A person key binding is signed with a P-256 key.");
  }

  if (payload.iss !== BINDING_ISSUER) throw new Error(`A person key binding is issued by ${BINDING_ISSUER}.`);
  if (payload.scope !== expectedScope) {
    throw new Error("That person key binding was signed for a different server.");
  }
  if (typeof payload.person !== "string" || typeof payload.iat !== "number") {
    throw new Error("That person key binding is missing a key or a time.");
  }

  const x = base64UrlDecode(jwk.x);
  const y = base64UrlDecode(jwk.y);
  const signature = base64UrlDecode(parts[2]);
  if (x.length !== 32 || y.length !== 32 || signature.length !== 64) {
    throw new Error("That person key binding's key or signature is the wrong length.");
  }
  const point = new Uint8Array(65);
  point[0] = 0x04;
  point.set(x, 1);
  point.set(y, 33);

  const ok = es256Valid(point, utf8(`${parts[0]}.${parts[1]}`), signature);
  if (!ok) throw new Error("That person key binding's signature does not check out.");

  const personPublicKey = base64UrlDecode(payload.person);
  if (personPublicKey.length !== 32) throw new Error("A person key is 32 bytes.");

  const identityThumbprint = jwkThumbprint(jwk as JsonWebKey);
  const proven = checkPop(
    payload,
    PERSON_POP_CONTEXT,
    identityThumbprint,
    (message, signature) => ed25519VerifyStrict(personPublicKey, message, signature),
    memberId,
  );

  return {
    personPublicKey,
    identityThumbprint,
    scope: asIdentityScope(payload.scope as string),
    signedAt: payload.iat,
    proven,
    ...(proven && typeof payload.prev === "string" ? { prev: payload.prev } : {}),
  };
}
