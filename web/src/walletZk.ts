import * as bbs from '@digitalbazaar/bbs-signatures';
import { api } from './api';
import { fromB64u, toB64u, utf8 } from './encoding';
import { get, put } from './walletStore';

/**
 * One BBS credential serves every shop: each presentation is a freshly randomised proof, and the only value two
 * shops can compare is the expiry. The price: it is not bound to a device key, so a copy works until it expires.
 */
export type ZkCredential = { messages: string[]; signature: string; publicKey: string; expiresAt: number };

const DISCLOSED = [0, 1, 2, 5]; // issuer, type, expiry, over 19

export async function issueZk(personaId: string): Promise<ZkCredential> {
  const credential = await api<ZkCredential>('/issuer-api/zk/issue', { personaId });
  await put('zk', credential);
  return credential;
}

export async function presentAgeZk(audience: string, nonce: string): Promise<{ proof: string; expiresAt: number }> {
  const credential = await get<ZkCredential>('zk');
  if (!credential) throw new Error('지갑에 영지식 자격증명이 없습니다. 지갑에서 먼저 받으세요.');
  if (credential.expiresAt * 1000 <= Date.now()) throw new Error('영지식 자격증명이 만료됐습니다. 지갑에서 다시 받으세요.');
  if (!credential.messages.includes('age_over_19=true')) throw new Error('19세 이상이 아니어서 증명을 만들 수 없습니다');
  const proof = await bbs.deriveProof({
    publicKey: fromB64u(credential.publicKey),
    signature: fromB64u(credential.signature),
    header: utf8('nq-zk-age-v1'),
    messages: credential.messages.map(utf8),
    presentationHeader: utf8(`${audience}\n${nonce}`),
    disclosedMessageIndexes: DISCLOSED,
    ciphersuite: 'BLS12-381-SHA-256',
  });
  return { proof: toB64u(proof), expiresAt: credential.expiresAt };
}
