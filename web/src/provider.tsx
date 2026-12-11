import { useEffect, useState } from 'react';
import { api, useRunner } from './api';
import { SHOP_ORIGINS } from './config';
import { Notice, Status, mount } from './ui';

type Asked = { requestId: string; nonce: string };

const NAME = window.location.hostname.startsWith('bank') ? '가짜 은행' : '가짜 통신사';
const WHAT = window.location.hostname.startsWith('bank') ? '계좌' : '휴대폰 회선';

function isRequest(data: unknown): data is Asked & { type: 'nq-recovery' } {
  const d = data as Record<string, unknown> | null;
  return d?.type === 'nq-recovery' && typeof d.requestId === 'string' && typeof d.nonce === 'string';
}

/** Like the wallet: the requester is whoever the browser says opened us, and the statement is bound to it. */
function Consent() {
  const [asked, setAsked] = useState<{ origin: string; request: Asked } | null>(null);
  const [code, setCode] = useState('');
  const { status, run } = useRunner();

  useEffect(() => {
    const onMessage = (event: MessageEvent) => {
      if (event.source !== window.opener || !isRequest(event.data)) return;
      setAsked((current) => current ?? { origin: event.origin, request: event.data });
    };
    window.addEventListener('message', onMessage);
    window.opener?.postMessage({ type: 'nq-ready' }, '*');
    return () => window.removeEventListener('message', onMessage);
  }, []);

  if (!window.opener) return <p>서비스에서 연 창이 아닙니다.</p>;
  if (!asked) return <p>요청을 기다리는 중…</p>;

  const known = SHOP_ORIGINS.includes(asked.origin);
  const reply = (message: object) =>
    window.opener.postMessage({ ...message, requestId: asked.request.requestId }, asked.origin);

  const approve = () => run(async () => {
    const { token } = await api<{ token: string }>('/api/attest', { code, audience: asked.origin, nonce: asked.request.nonce });
    reply({ type: 'nq-result', result: token });
  });

  return (
    <main>
      <h1>{NAME} — 본인 확인</h1>
      <Status status={status} />
      <section>
        <p>요청자: <strong data-testid="requester">{asked.origin}</strong></p>
        {!known && <p className="status bad">등록되지 않은 요청자입니다. 아무것도 보내지 않습니다.</p>}
        <p>보내는 것: <strong>이 판매자 전용의 {WHAT} 확인값</strong>. 이름, 번호, 계좌번호는 보내지 않습니다.</p>
        {known && (
          <>
            <input aria-label="소지 확인 코드" type="password" autoComplete="off" placeholder="소지 확인 코드"
              value={code} onChange={(e) => setCode(e.target.value)} />
            <button onClick={approve}>확인</button>
          </>
        )}
        <button onClick={() => reply({ type: 'nq-refused', reason: '사용자가 거절했습니다' })}>거절</button>
      </section>
    </main>
  );
}

function Home() {
  return (
    <main>
      <h1>{NAME}</h1>
      <Notice />
      <p>실제 연동이 아닌 흉내입니다. 소지 확인 코드를 아는 사람이 그 {WHAT}를 가진 것으로 간주합니다.</p>
      <p className="note">본인의 코드는 .data/secrets.json 에 있습니다 (telecomOwnerCode, bankOwnerCode).</p>
    </main>
  );
}

mount(new URLSearchParams(window.location.search).has('request') ? <Consent /> : <Home />);
