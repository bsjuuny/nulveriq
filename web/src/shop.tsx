import { startAuthentication, startRegistration } from '@simplewebauthn/browser';
import { useCallback, useEffect, useState } from 'react';
import { api, useRunner } from './api';
import { packCode, unpackCode } from './encoding';
import { AccountSafety, Recover } from './recovery';
import { Notice, Status, mount } from './ui';
import { askWallet } from './walletBridge';

type Order = { orderRef: string; item: string; status: string };
const ITEMS: Record<string, string> = { mug: '머그컵', wine: '와인 (성인 전용, 가상)' };

function Shop() {
  const shopName = window.location.hostname.split('.')[0];
  const [nickname, setNickname] = useState<string | null>(null);
  const [name, setName] = useState('');
  const [orders, setOrders] = useState<Order[]>([]);
  const [lastLogin, setLastLogin] = useState<string | null>(null);
  const [lastProof, setLastProof] = useState<string | null>(null);
  const [lastZk, setLastZk] = useState<{ proof: string; expiresAt: number } | null>(null);
  const [coldRequest, setColdRequest] = useState('');
  const [coldAnswer, setColdAnswer] = useState('');
  const { status, run } = useRunner();

  const refresh = useCallback(async () => {
    try {
      setNickname((await api<{ nickname: string }>('/api/me')).nickname);
      setOrders(await api<Order[]>('/api/orders'));
    } catch {
      setNickname(null);
      setOrders([]);
    }
  }, []);
  useEffect(() => { void refresh(); }, [refresh]);

  const register = () => run(async () => {
    const options = await api<{ publicKey: never }>('/api/register/options', { nickname: name });
    const credential = await startRegistration({ optionsJSON: options.publicKey });
    await api('/api/register/verify', { credential: JSON.stringify(credential) });
    await refresh();
    return '패스키로 가입했습니다';
  });

  const login = () => run(async () => {
    const options = await api<{ publicKey: never }>('/api/login/options', {});
    const credential = JSON.stringify(await startAuthentication({ optionsJSON: options.publicKey }));
    await api('/api/login/verify', { credential });
    setLastLogin(credential);
    await refresh();
    return '로그인했습니다';
  });

  const replayLogin = () => run(async () => {
    await api('/api/login/options', {});
    await api('/api/login/verify', { credential: lastLogin });
    return '재전송이 통과했습니다 (문제)';
  });

  const logout = () => run(async () => { await api('/api/logout', {}); await refresh(); return '로그아웃했습니다'; });

  const proveAge = () => run(async () => {
    const presentation = await askWallet<string>(async () => {
      const { nonce } = await api<{ nonce: string }>('/api/age/request', {});
      return { type: 'nq-age', nonce };
    });
    await api('/api/age/verify', { presentation });
    setLastProof(presentation);
    return '성인 확인 완료 — 받은 항목은 age_over_19 하나입니다';
  });

  const replayProof = () => run(async () => {
    await api('/api/age/request', {});
    await api('/api/age/verify', { presentation: lastProof });
    return '재전송이 통과했습니다 (문제)';
  });

  const proveAgeZk = () => run(async () => {
    const presentation = await askWallet<{ proof: string; expiresAt: number }>(async () => {
      const { nonce } = await api<{ nonce: string }>('/api/age/request', {});
      return { type: 'nq-age-zk', nonce };
    });
    await api('/api/age/verify-zk', presentation);
    setLastZk(presentation);
    return '영지식 증명으로 성인 확인 완료';
  });

  const replayZk = () => run(async () => {
    await api('/api/age/request', {});
    await api('/api/age/verify-zk', lastZk);
    return '재전송이 통과했습니다 (문제)';
  });

  // For a wallet that has no network: the request and the answer are carried across by hand.
  const askCold = () => run(async () => {
    const { nonce } = await api<{ nonce: string }>('/api/age/request', {});
    setColdRequest(packCode({ aud: window.location.origin, nonce }));
    setColdAnswer('');
    return '요청 코드를 콜드월렛에 옮기세요';
  });

  const submitCold = () => run(async () => {
    await api('/api/age/verify', unpackCode<{ presentation: string }>(coldAnswer));
    return '콜드월렛 서명으로 성인 확인 완료';
  });

  const order = (item: string) => run(async () => {
    await api('/api/orders', { item });
    await refresh();
    return '주문했습니다. 지갑에서 배송지를 보내세요';
  });

  const sendAddress = (orderRef: string) => run(async () => {
    const sealed = await askWallet<{ enc: string; ciphertext: string }>(async () => ({ type: 'nq-delivery', orderRef }));
    try {
      await api(`/api/orders/${orderRef}/delivery`, sealed);
    } finally {
      await refresh().catch(() => {}); // the carrier may have it even if the answer was lost; keep the first error
    }
    return '암호화된 배송지를 배송업체에 전달했습니다';
  });

  const change = (orderRef: string, action: 'cancel' | 'return') => run(async () => {
    try {
      await api(`/api/orders/${orderRef}/${action}`, {});
    } finally {
      await refresh().catch(() => {}); // a refusal usually means the state moved on; keep the first error
    }
    return action === 'cancel' ? '취소하고 배송지 접근을 폐기했습니다' : '반품 접수: 배송업체 접근을 다시 열었습니다';
  });

  return (
    <main>
      <h1>{shopName} — 판매자</h1>
      <Notice />
      <Status status={status} />
      {nickname === null ? (
        <>
        <section>
          <h2>패스키 가입 / 로그인</h2>
          <input aria-label="별명" placeholder="별명" value={name} maxLength={40} onChange={(e) => setName(e.target.value)} />
          <button onClick={register}>패스키로 가입</button>
          <button onClick={login}>패스키로 로그인</button>
          {lastLogin && <button onClick={replayLogin}>방금 로그인 응답 재전송</button>}
        </section>
        <Recover run={run} />
        </>
      ) : (
        <>
          <section>
            <h2>{nickname} 님</h2>
            <p>패스키 계정에는 이름·전화번호·생년월일·배송지를 저장하지 않습니다. 저장하는 것은 별명, 로그인에 필요한 공개키와 부속 값, 주문 기록과 시각 정보입니다.</p>
            <button onClick={logout}>로그아웃</button>
          </section>
          <AccountSafety run={run} />
          <section>
            <h2>성인 증명</h2>
            <button onClick={proveAge}>지갑으로 성인 증명</button>
            {lastProof && <button onClick={replayProof}>방금 증명 재전송</button>}
            <button onClick={proveAgeZk}>영지식 증명으로 성인 확인</button>
            {lastZk && <button onClick={replayZk}>방금 영지식 증명 재전송</button>}
            <h3>콜드월렛으로</h3>
            <button onClick={askCold}>요청 코드 만들기</button>
            <textarea aria-label="요청 코드" readOnly value={coldRequest} />
            <textarea aria-label="응답 코드" value={coldAnswer} onChange={(e) => setColdAnswer(e.target.value)} />
            <button onClick={submitCold}>응답 코드 제출</button>
          </section>
          <section>
            <h2>주문</h2>
            <button onClick={() => run(async () => { await refresh(); return '배송 상태를 다시 읽었습니다'; })}>상태 새로고침</button>
            {Object.entries(ITEMS).map(([id, label]) => <button key={id} onClick={() => order(id)}>{label} 주문</button>)}
            <table>
              <tbody>
                {orders.map((o) => (
                  <tr key={o.orderRef}>
                    <td>{ITEMS[o.item]} <span className="note">{o.orderRef.slice(0, 8)}…</span></td>
                    <td data-testid="order-status">{o.status}</td>
                    <td>
                      {o.status === 'NEW' && <button onClick={() => sendAddress(o.orderRef)}>배송지 보내기</button>}
                      {o.status === 'SHIPPING' && <button onClick={() => change(o.orderRef, 'cancel')}>취소</button>}
                      {o.status === 'DELIVERED' && <button onClick={() => change(o.orderRef, 'return')}>반품</button>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </section>
        </>
      )}
    </main>
  );
}

mount(<Shop />);
