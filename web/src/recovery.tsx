import { startRegistration } from '@simplewebauthn/browser';
import { useCallback, useEffect, useState } from 'react';
import { api } from './api';
import { BANK_ORIGIN, TELECOM_ORIGIN } from './config';
import { askWallet } from './walletBridge';

type Run = (action: () => Promise<string | void>) => Promise<void>;
type Proofs = { telecom?: string; bank?: string };

/** Opens one provider and keeps its signed statement until both are in. */
function useProofs(run: Run, noncePath: string) {
  const [proofs, setProofs] = useState<Proofs>({});
  const ask = (which: keyof Proofs, label: string) => run(async () => {
    const token = await askWallet<string>(async () => {
      const { nonce } = await api<{ nonce: string }>(noncePath, {});
      return { type: 'nq-recovery', nonce };
    }, which === 'telecom' ? TELECOM_ORIGIN : BANK_ORIGIN);
    setProofs((current) => ({ ...current, [which]: token }));
    return `${label} 확인을 받았습니다`;
  });
  return { proofs, ask, clear: () => setProofs({}) };
}

/** Signed in: second device, linking the recovery factors, and the warning with its cancel button. */
export function AccountSafety({ run }: { run: Run }) {
  const [passkeys, setPasskeys] = useState<string[]>([]);
  const [state, setState] = useState<{ linked: boolean; activatesAt?: string }>({ linked: false });
  const { proofs, ask, clear } = useProofs(run, '/api/recovery/enroll/nonce');

  const refresh = useCallback(async () => {
    setState(await api('/api/recovery'));
    setPasskeys(await api<string[]>('/api/passkeys'));
  }, []);
  useEffect(() => { void refresh().catch(() => {}); }, [refresh]);

  const act = (action: () => Promise<string>) => run(async () => {
    try {
      return await action();
    } finally {
      await refresh().catch(() => {});
    }
  });

  const add = () => act(async () => {
    const options = await api<{ publicKey: never }>('/api/passkeys/options', {});
    const credential = await startRegistration({ optionsJSON: options.publicKey });
    await api('/api/passkeys/verify', { credential: JSON.stringify(credential) });
    return '패스키를 추가했습니다';
  });

  return (
    <>
      {state.activatesAt && (
        <section className="warning" data-testid="recovery-warning">
          <h2>누군가 이 계정의 복구를 신청했습니다</h2>
          <p>{new Date(state.activatesAt).toLocaleString()} 이후 새 패스키가 켜지고 기존 패스키는 폐기됩니다.</p>
          <button onClick={() => act(async () => { await api('/api/recovery/cancel', {}); return '복구를 취소했습니다'; })}>
            복구 취소 (내가 아닙니다)
          </button>
        </section>
      )}
      <section>
        <h2>패스키 관리</h2>
        <button onClick={add}>다른 기기의 패스키 추가</button>
        <ul data-testid="passkeys">
          {passkeys.map((id) => (
            <li key={id}>
              {id.slice(0, 10)}…
              {passkeys.length > 1 && (
                <button onClick={() => act(async () => { await api('/api/passkeys/remove', { id }); return '패스키를 폐기했습니다'; })}>
                  폐기
                </button>
              )}
            </li>
          ))}
        </ul>
      </section>
      <section>
        <h2>계정 복구 설정</h2>
        <p data-testid="recovery-linked">{state.linked ? '통신사와 계좌가 연결되어 있습니다.' : '아직 연결하지 않았습니다.'}</p>
        <button onClick={() => ask('telecom', '통신사')}>통신사 연결{proofs.telecom ? ' ✓' : ''}</button>
        <button onClick={() => ask('bank', '은행')}>은행 계좌 연결{proofs.bank ? ' ✓' : ''}</button>
        <button disabled={!proofs.telecom || !proofs.bank} onClick={() => act(async () => {
          try {
            await api('/api/recovery/enroll', proofs);
          } finally {
            clear();
          }
          return '복구 수단을 저장했습니다';
        })}>복구 수단 저장</button>
      </section>
    </>
  );
}

/** Signed out, every passkey lost. */
export function Recover({ run }: { run: Run }) {
  const { proofs, ask, clear } = useProofs(run, '/api/recovery/nonce');

  const submit = () => run(async () => {
    try {
      const options = await api<{ publicKey: never }>('/api/recovery/options', proofs);
      let activatesAt: string;
      try {
        const credential = await startRegistration({ optionsJSON: options.publicKey });
        ({ activatesAt } = await api<{ activatesAt: string }>('/api/recovery/finish', { credential: JSON.stringify(credential) }));
      } catch (error) {
        await api('/api/recovery/abort', {}).catch(() => {}); // free the reservation so that it can be retried
        throw error;
      }
      return `복구를 신청했습니다. ${new Date(activatesAt).toLocaleTimeString()} 이후에 새 패스키로 로그인하세요`;
    } finally {
      clear();
    }
  });

  return (
    <section>
      <h2>패스키를 모두 잃었을 때</h2>
      <p className="note">가입 후 미리 연결한 통신사와 계좌가 모두 필요하고, 새 패스키는 대기 시간이 지나야 켜집니다.</p>
      <button onClick={() => ask('telecom', '통신사')}>통신사 본인확인{proofs.telecom ? ' ✓' : ''}</button>
      <button onClick={() => ask('bank', '은행')}>등록 계좌 확인{proofs.bank ? ' ✓' : ''}</button>
      <button disabled={!proofs.telecom || !proofs.bank} onClick={submit}>복구 신청</button>
    </section>
  );
}
