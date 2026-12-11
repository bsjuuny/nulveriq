// A minimal software authenticator, so the server's own checks (origin, RP ID, challenge, flags, signature)
// can be tested with correctly signed but wrong inputs that a real browser would never produce.
import { createHash, generateKeyPairSync, randomBytes, sign } from 'node:crypto';

const sha256 = (data) => createHash('sha256').update(data).digest();
const b64u = (data) => Buffer.from(data).toString('base64url');

/** Just enough CBOR for an attestation object and a COSE key. */
function cbor(value) {
  const head = (major, n) => {
    if (n < 24) return Buffer.from([(major << 5) | n]);
    if (n < 256) return Buffer.from([(major << 5) | 24, n]);
    return Buffer.from([(major << 5) | 25, n >> 8, n & 0xff]);
  };
  if (typeof value === 'number') return value >= 0 ? head(0, value) : head(1, -1 - value);
  if (typeof value === 'string') return Buffer.concat([head(3, Buffer.byteLength(value)), Buffer.from(value)]);
  if (Buffer.isBuffer(value)) return Buffer.concat([head(2, value.length), value]);
  return Buffer.concat([head(5, value.size), ...[...value].flatMap(([k, v]) => [cbor(k), cbor(v)])]);
}

export function createAuthenticator() {
  const { privateKey, publicKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const jwk = publicKey.export({ format: 'jwk' });
  const id = randomBytes(32);
  let counter = 0;
  let userHandle;

  const authData = (rpId, flags, extra = Buffer.alloc(0)) => {
    const count = Buffer.alloc(4);
    count.writeUInt32BE(++counter);
    return Buffer.concat([sha256(rpId), Buffer.from([flags]), count, extra]);
  };
  const clientData = (type, challenge, origin) =>
    Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false }));

  return {
    register({ publicKey: options }, { origin, rpId }) {
      userHandle = options.user.id;
      const cose = cbor(new Map([[1, 2], [3, -7], [-1, 1], [-2, Buffer.from(jwk.x, 'base64url')], [-3, Buffer.from(jwk.y, 'base64url')]]));
      const length = Buffer.from([0, id.length]);
      const data = authData(rpId, 0x45, Buffer.concat([Buffer.alloc(16), length, id, cose]));
      return JSON.stringify({
        id: b64u(id), rawId: b64u(id), type: 'public-key', clientExtensionResults: {},
        response: {
          clientDataJSON: b64u(clientData('webauthn.create', options.challenge, origin)),
          attestationObject: b64u(cbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', data]]))),
        },
      });
    },
    assert({ publicKey: options }, { origin, rpId, flags = 0x05, challenge = options.challenge, signingKey = privateKey }) {
      const client = clientData('webauthn.get', challenge, origin);
      const data = authData(rpId, flags);
      return JSON.stringify({
        id: b64u(id), rawId: b64u(id), type: 'public-key', clientExtensionResults: {},
        response: {
          clientDataJSON: b64u(client),
          authenticatorData: b64u(data),
          signature: b64u(sign('sha256', Buffer.concat([data, sha256(client)]), signingKey)),
          userHandle,
        },
      });
    },
  };
}
