import { useState } from 'react';
import { useRunner } from './api';
import { SHOP_ORIGINS } from './config';
import { fromB64u, packCode, unpackCode } from './encoding';
import { Notice, Status, mount } from './ui';
import { presentAge } from './walletCrypto';
import { get, put } from './walletStore';

type ColdKey = { privateKey: CryptoKey; x: string; y: string };
type Asked = { aud: string; nonce: string };

/** Keys are made here and never leave. Only public keys, credentials and signed answers are carried across. */
async function makeKeys(): Promise<string> {
  const keys = [];
  for (const origin of SHOP_ORIGINS) {
    const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
    const { kty, crv, x, y } = await crypto.subtle.exportKey('jwk', pair.publicKey);
    await put(`coldkey:${origin}`, { privateKey: pair.privateKey, x, y } as ColdKey);
    keys.push({ kty, crv, x, y });
  }
  return packCode({ keys });
}

async function storeCredentials(code: string): Promise<void> {
  const { credentials } = unpackCode<{ credentials: string[] }>(code);
  for (const [i, origin] of SHOP_ORIGINS.entries()) {
    const key = await get<ColdKey>(`coldkey:${origin}`);
    const payload = credentials?.[i]?.split('~')[0].split('.')[1];
    const bound = payload && JSON.parse(new TextDecoder().decode(fromB64u(payload))).cnf?.jwk;
    if (!key || bound?.x !== key.x || bound?.y !== key.y) throw new Error('이 장치의 열쇠로 발급된 자격증명이 아닙니다');
    await put(`credential:${origin}`, { privateKey: key.privateKey, sdJwt: credentials[i] });
  }
}

function Cold() {
  const [keyCode, setKeyCode] = useState('');
  const [credentialCode, setCredentialCode] = useState('');
  const [requestCode, setRequestCode] = useState('');
  const [asked, setAsked] = useState<Asked | null>(null);
  const [answer, setAnswer] = useState('');
  const { status, run } = useRunner();

  return (
    <main>
      <h1>콜드월렛</h1>
      <Notice />
      <p className="note">
        이 화면은 파일 하나로 되어 있고, 어떤 주소도 불러오지 못하게 정책(CSP)으로 막혀 있습니다. 한 번 열면 네트워크를 끊어도 됩니다.
        실제 콜드월렛은 별도 기기여야 하며, 같은 PC의 이 화면은 흐름을 보여 줄 뿐입니다.
      </p>
      <Status status={status} />
      <section>
        <h2>1. 열쇠 만들기</h2>
        <button onClick={() => run(async () => { setKeyCode(await makeKeys()); return '열쇠를 만들었습니다. 발급 요청 코드를 온라인 지갑에 옮기세요'; })}>
          열쇠 만들기
        </button>
        <textarea aria-label="발급 요청 코드" readOnly value={keyCode} />
      </section>
      <section>
        <h2>2. 자격증명 넣기</h2>
        <textarea aria-label="자격증명 코드" value={credentialCode} onChange={(e) => setCredentialCode(e.target.value)} />
        <button onClick={() => run(async () => { await storeCredentials(credentialCode); return '자격증명을 저장했습니다'; })}>
          자격증명 저장
        </button>
      </section>
      <section>
        <h2>3. 요청에 서명</h2>
        <textarea aria-label="요청 코드" value={requestCode} onChange={(e) => { setRequestCode(e.target.value); setAsked(null); setAnswer(''); }} />
        <button onClick={() => run(async () => {
          const request = unpackCode<Asked>(requestCode);
          if (!SHOP_ORIGINS.includes(request.aud) || typeof request.nonce !== 'string') throw new Error('등록되지 않은 요청자입니다');
          setAsked(request);
          setAnswer('');
          return '요청 내용을 확인하세요';
        })}>요청 확인</button>
        {asked && (
          <>
            <p>요청자: <strong data-testid="requester">{asked.aud}</strong></p>
            <p>보내는 것: <strong>19세 이상 여부</strong>만.</p>
            <p className="warning">
              이 장치는 요청이 정말 그 사이트에서 왔는지 알 수 없습니다. 지금 코드를 복사한 화면의 주소가 위와 같은지 직접 확인하세요.
            </p>
            <button onClick={() => run(async () => {
              setAnswer(packCode({ presentation: await presentAge(asked.aud, asked.nonce) }));
              setAsked(null);
              return '서명했습니다. 응답 코드를 2분 안에 판매자 화면에 옮기세요';
            })}>승인하고 서명</button>
          </>
        )}
        <textarea aria-label="응답 코드" readOnly value={answer} />
      </section>
    </main>
  );
}

mount(<Cold />);
