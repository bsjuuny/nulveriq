import { Aes128Gcm, CipherSuite, DhkemP256HkdfSha256, HkdfSha256 } from '@hpke/core';
import { api } from './api';
import { fromB64u, toB64u, utf8 } from './encoding';

/** Everything a thief gets from a fully breached carrier: its database, its key file and its custodian access. */
export type Stolen = {
  privateKey: string;
  custodianKey: string;
  shipments: { SHOP_ORIGIN: string; ORDER_REF: string; ENC: string; CIPHERTEXT: string }[];
};

async function carrierHalf(stolen: Stolen, shipment: Stolen['shipments'][number]) {
  const suite = new CipherSuite({ kem: new DhkemP256HkdfSha256(), kdf: new HkdfSha256(), aead: new Aes128Gcm() });
  const recipientKey = await suite.kem.deserializePrivateKey(fromB64u(stolen.privateKey).buffer);
  const context = await suite.createRecipientContext(
    { recipientKey, enc: fromB64u(shipment.ENC).buffer, info: utf8('nq-delivery-v2/carrier').buffer });
  const aad = utf8(`${shipment.SHOP_ORIGIN}|${shipment.ORDER_REF}`);
  return new Uint8Array(await context.open(fromB64u(shipment.CIPHERTEXT.split('.')[1]).buffer, aad.buffer));
}

async function decrypt(shipment: Stolen['shipments'][number], whole: Uint8Array<ArrayBuffer>): Promise<string> {
  const [, , , , iv, body] = shipment.CIPHERTEXT.split('.');
  const key = await crypto.subtle.importKey('raw', whole, 'AES-GCM', false, ['decrypt']);
  const additionalData = utf8(`${shipment.SHOP_ORIGIN}|${shipment.ORDER_REF}`);
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: fromB64u(iv), additionalData }, key, fromB64u(body));
  return new TextDecoder().decode(plain);
}

/** With the database and key file only: how many key halves open, and how many addresses. */
export async function openWithCarrierAlone(stolen: Stolen): Promise<{ halves: number; addresses: number }> {
  let halves = 0;
  let addresses = 0;
  for (const shipment of stolen.shipments) {
    const half = await carrierHalf(stolen, shipment);
    halves++;
    try {
      await decrypt(shipment, half);
      addresses++;
    } catch { /* half a key opens nothing */ }
  }
  return { halves, addresses };
}

/**
 * Also holding the carrier's access to the custodian: asks for every order's other half in turn. The custodian
 * only limits the pace and keeps a record, so whatever fits under the hourly limit is read.
 */
export async function takeThroughCustodian(stolen: Stolen) {
  let opened = 0;
  let refused = '';
  let address = '';
  for (const shipment of stolen.shipments) {
    const [, , enc, sealed] = shipment.CIPHERTEXT.split('.');
    try {
      const { share } = await api<{ share: string }>('/custodian-api/release',
        { shopOrigin: shipment.SHOP_ORIGIN, orderRef: shipment.ORDER_REF, enc, share: sealed },
        { 'X-Carrier-Key': stolen.custodianKey });
      const mine = await carrierHalf(stolen, shipment);
      const theirs = fromB64u(share);
      address = await decrypt(shipment, fromB64u(toB64u(mine.map((byte, i) => byte ^ theirs[i]))));
      opened++;
    } catch (error) {
      refused = (error as Error).message;
    }
  }
  return { opened, total: stolen.shipments.length, refused, address };
}
