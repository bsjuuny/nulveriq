import { Aes128Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from '@hpke/core';
import { SignJWT } from 'jose';
import { api } from './api';
import { SHOP_ORIGINS } from './config';
import { fromB64u, packCode, sha256, toB64u, unpackCode, utf8 } from './encoding';
import { Address, StoredCredential, get, put } from './walletStore';

/** One non-extractable key and one credential per shop, so the shops see nothing in common. */
export async function issueCredentials(personaId: string): Promise<void> {
  const pairs = await Promise.all(SHOP_ORIGINS.map(() =>
    crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])));
  const holderKeys = await Promise.all(pairs.map(async (pair) => {
    const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', pair.publicKey);
    return { kty, crv, x, y };
  }));
  const { credentials } = await api<{ credentials: string[] }>('/issuer-api/issue', { personaId, holderKeys });
  await Promise.all(SHOP_ORIGINS.map((origin, i) =>
    put(`credential:${origin}`, { privateKey: pairs[i].privateKey, sdJwt: credentials[i] } satisfies StoredCredential)));
}

/** Discloses only age_over_19 and signs it for this audience and nonce. */
export async function presentAge(audience: string, nonce: string): Promise<string> {
  const stored = await get<StoredCredential>(`credential:${audience}`);
  if (!stored) throw new Error('지갑에 이 서비스용 자격증명이 없습니다. 지갑에서 먼저 발급받으세요.');
  const [jwt, ...disclosures] = stored.sdJwt.split('~').filter(Boolean);
  const age = disclosures.find((d) => JSON.parse(new TextDecoder().decode(fromB64u(d)))[1] === 'age_over_19');
  if (!age) throw new Error('age_over_19 항목이 없습니다');
  const presented = `${jwt}~${age}~`;
  const binding = await new SignJWT({ nonce, sd_hash: toB64u(await sha256(utf8(presented))) })
    .setProtectedHeader({ alg: 'ES256', typ: 'kb+jwt' })
    .setAudience(audience)
    .setIssuedAt()
    .sign(stored.privateKey);
  return presented + binding;
}

/**
 * Encrypts the address with a fresh key and gives half of that key to the carrier and half to the custodian,
 * each sealed with HPKE. Both public keys come through the wallet's own origin, never through a shop.
 */
export async function encryptAddress(shopOrigin: string, orderRef: string, address: Address) {
  const suite = new CipherSuite({ kem: new DhkemP256HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes128Gcm() });
  const aad = utf8(`${shopOrigin}|${orderRef}`);
  const sealTo = async (path: string, info: string, half: Uint8Array<ArrayBuffer>) => {
    const { publicKey } = await api<{ publicKey: string }>(path);
    const recipientPublicKey = await suite.kem.deserializePublicKey(fromB64u(publicKey).buffer);
    const sender = await suite.createSenderContext({ recipientPublicKey, info: utf8(info).buffer });
    return { enc: toB64u(sender.enc), sealed: toB64u(await sender.seal(half.buffer, aad.buffer)) };
  };
  const mine = crypto.getRandomValues(new Uint8Array(32));
  const theirs = crypto.getRandomValues(new Uint8Array(32));
  const key = await crypto.subtle.importKey('raw', mine.map((byte, i) => byte ^ theirs[i]), 'AES-GCM', false, ['encrypt']);
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const body = await crypto.subtle.encrypt({ name: 'AES-GCM', iv, additionalData: aad }, key, utf8(JSON.stringify(address)));
  const [carrier, custodian] = await Promise.all([
    sealTo('/carrier-api/public-key', 'nq-delivery-v2/carrier', mine),
    sealTo('/custodian-api/public-key', 'nq-delivery-v2/custodian', theirs),
  ]);
  return {
    enc: carrier.enc,
    ciphertext: ['v2', carrier.sealed, custodian.enc, custodian.sealed, toB64u(iv), toB64u(body)].join('.'),
  };
}

/** Online half of the cold wallet: has credentials issued to keys that exist only on the other device. */
export async function issueForColdWallet(personaId: string, keyCode: string): Promise<string> {
  const { keys } = unpackCode<{ keys: unknown[] }>(keyCode);
  if (keys?.length !== SHOP_ORIGINS.length) throw new Error('발급 요청 코드가 아닙니다');
  const { credentials } = await api<{ credentials: string[] }>('/issuer-api/issue', { personaId, holderKeys: keys });
  return packCode({ credentials });
}
