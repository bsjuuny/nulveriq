import { useEffect, useState } from 'react';
import { api, useRunner } from './api';
import { COLD_ORIGIN, SHOP_ORIGINS } from './config';
import { Notice, Status, mount } from './ui';
import type { WalletRequest } from './walletBridge';
import { encryptAddress, issueCredentials, issueForColdWallet, presentAge } from './walletCrypto';
import { Address, get, put } from './walletStore';
import { issueZk, presentAgeZk } from './walletZk';

const DEFAULT_ADDRESS: Address = { recipient: '김가상', address: '가상시 예시구 비밀로 7, CANARY-ADDR-001' };

type Asked = WalletRequest & { requestId: string };

function isRequest(data: unknown): data is Asked {
  const d = data as Record<string, unknown> | null;
  if (typeof d?.requestId !== 'string') return false;
  return ((d.type === 'nq-age' || d.type === 'nq-age-zk') && typeof d.nonce === 'string')
    || (d.type === 'nq-delivery' && typeof d.orderRef === 'string');
}

/** Consent screen. The requester shown here is the origin the browser reports. */
function Consent() {
  const [asked, setAsked] = useState<{ origin: string; request: Asked } | null>(null);
  const [address, setAddress] = useState(DEFAULT_ADDRESS);
  const { status, run } = useRunner();

  useEffect(() => {
    void get<Address>('address').then((saved) => saved && setAddress(saved));
    const onMessage = (event: MessageEvent) => {
      if (event.source !== window.opener || !isRequest(event.data)) return;
      setAsked((current) => current ?? { origin: event.origin, request: event.data });
    };
    window.addEventListener('message', onMessage);
    // Carries no data, so any opener may receive it.
    window.opener?.postMessage({ type: 'nq-ready' }, '*');
    return () => window.removeEventListener('message', onMessage);
  }, []);

  if (!window.opener) return <p>서비스에서 연 창이 아닙니다.</p>;
  if (!asked) return <p>요청을 기다리는 중…</p>;

  const known = SHOP_ORIGINS.includes(asked.origin);
  const reply = (message: object) =>
    window.opener.postMessage({ ...message, requestId: asked.request.requestId }, asked.origin);

  const approve = () => run(async () => {
    const { request } = asked;
    const result = request.type === 'nq-age' ? await presentAge(asked.origin, request.nonce)
      : request.type === 'nq-age-zk' ? await presentAgeZk(asked.origin, request.nonce)
      : await encryptAddress(asked.origin, request.orderRef, address);
    reply({ type: 'nq-result', result });
  });

  return (
    <main>
      <h1>지갑 — 승인 요청</h1>
      <Status status={status} />
      <section>
        <p>요청자: <strong data-testid="requester">{asked.origin}</strong></p>
        {!known && <p className="status bad">등록되지 않은 요청자입니다. 아무것도 보내지 않습니다.</p>}
        {asked.request.type !== 'nq-delivery'
          ? <p>보내는 것: <strong>19세 이상 여부</strong>만. 이름과 생년월일은 보내지 않습니다.
              {asked.request.type === 'nq-age-zk' && ' (영지식 증명: 만료 시각 외에는 서비스끼리 맞춰 볼 값이 없습니다)'}</p>
          : (
            <>
              <p>주문: <strong>{asked.request.orderRef.slice(0, 8)}…</strong></p>
              <p>보내는 것: <strong>암호문</strong>. 배송업체와 열쇠 보관소가 함께해야 풀립니다. 대상: {address.recipient}, {address.address}</p>
            </>
          )}
        {known && <button onClick={approve}>승인</button>}
        <button onClick={() => reply({ type: 'nq-refused', reason: '사용자가 거절했습니다' })}>거절</button>
      </section>
    </main>
  );
}

function Home() {
  const [personas, setPersonas] = useState<{ id: string; label: string }[]>([]);
  const [persona, setPersona] = useState('adult');
  const [address, setAddress] = useState(DEFAULT_ADDRESS);
  const [keyCode, setKeyCode] = useState('');
  const [credentialCode, setCredentialCode] = useState('');
  const { status, run } = useRunner();

  useEffect(() => {
    void api<{ id: string; label: string }[]>('/issuer-api/personas').then(setPersonas);
    void get<Address>('address').then((saved) => (saved ? setAddress(saved) : put('address', DEFAULT_ADDRESS)));
  }, []);

  return (
    <main>
      <h1>지갑</h1>
      <Notice />
      <p className="note">웹 지갑은 샌드박스 전용입니다. 이 페이지의 코드를 배포하는 쪽이 키를 악용할 수 있습니다.</p>
      <Status status={status} />
      <section>
        <h2>가상 신원 확인과 발급</h2>
        <select aria-label="가상 인물" value={persona} onChange={(e) => setPersona(e.target.value)}>
          {personas.map((p) => <option key={p.id} value={p.id}>{p.label}</option>)}
        </select>
        <button onClick={() => run(async () => { await issueCredentials(persona); return '서비스별 자격증명 2개를 발급받았습니다'; })}>
          발급받기
        </button>
      </section>
      <section>
        <h2>영지식 자격증명</h2>
        <p className="note">한 장을 모든 판매자에게 씁니다. 짧게 만료되므로 필요할 때 다시 받으세요. 위에서 고른 가상 인물 것을 받습니다.</p>
        <button onClick={() => run(async () => {
          const { expiresAt } = await issueZk(persona);
          return `영지식 자격증명을 받았습니다 (만료 ${new Date(expiresAt * 1000).toLocaleTimeString()})`;
        })}>영지식 자격증명 받기</button>
      </section>
      <section>
        <h2>콜드월렛용 발급</h2>
        <p className="note">
          <a href={COLD_ORIGIN} target="_blank" rel="noreferrer">콜드월렛</a>에서 만든 발급 요청 코드를 붙여 넣으세요.
          위에서 고른 가상 인물의 자격증명을 그 열쇠에 묶어 발급합니다.
        </p>
        <textarea aria-label="발급 요청 코드" value={keyCode} onChange={(e) => setKeyCode(e.target.value)} />
        <button onClick={() => run(async () => {
          setCredentialCode(await issueForColdWallet(persona, keyCode));
          return '콜드월렛용 자격증명을 발급했습니다. 아래 코드를 콜드월렛에 옮기세요';
        })}>콜드월렛 자격증명 발급</button>
        <textarea aria-label="자격증명 코드" readOnly value={credentialCode} />
      </section>
      <section>
        <h2>배송지 (이 브라우저에만 저장)</h2>
        <input aria-label="받는 사람" value={address.recipient} onChange={(e) => setAddress({ ...address, recipient: e.target.value })} />
        <input aria-label="주소" size={50} value={address.address} onChange={(e) => setAddress({ ...address, address: e.target.value })} />
        <button onClick={() => run(async () => { await put('address', address); return '저장했습니다'; })}>저장</button>
      </section>
    </main>
  );
}

mount(new URLSearchParams(window.location.search).has('request') ? <Consent /> : <Home />);
