import { useState } from 'react';

const MESSAGES: Record<string, string> = {
  login_required: '로그인이 필요합니다',
  login_rejected: '로그인 거부: 서명 또는 challenge가 맞지 않습니다',
  registration_rejected: '등록 거부',
  no_pending_request: '거부: 대기 중인 요청이 없습니다',
  wrong_nonce: '거부: nonce가 다릅니다 (재전송)',
  wrong_audience: '거부: 다른 서비스용 증명입니다',
  not_adult: '거부: 성인이 아닙니다',
  zk_rejected: '거부: 영지식 증명이 맞지 않습니다 (재전송·다른 서비스·변조)',
  zk_expired: '거부: 만료된 영지식 자격증명입니다',
  zk_unavailable: '영지식 검사 서비스에 연결할 수 없습니다',
  revoked: '거부: 폐기된 자격증명입니다',
  age_proof_required: '성인 증명이 먼저 필요합니다',
  access_closed: '열람 불가: 기간·횟수·상태 제한',
  release_limit: '열람 불가: 열쇠 보관소의 주문당 한도를 넘었습니다',
  release_rate: '열람 불가: 열쇠 보관소의 시간당 한도를 넘었습니다',
  custodian_unavailable: '열쇠 보관소에 연결할 수 없어 열 수 없습니다',
  operator_required: '거부: 담당자 토큰이 필요합니다',
  order_state: '지금 주문 상태에서는 할 수 없습니다',
  recovery_rejected: '복구 거부: 연결해 둔 통신사와 계좌가 모두 맞아야 합니다',
  recovery_pending: '이미 대기 중인 복구 신청이 있습니다',
  recovery_in_progress: '이미 열려 있는 복구 등록이 있습니다. 그 창에서 마치거나 5분 뒤 다시 시도하세요',
  nothing_to_cancel: '취소할 복구 신청이 없습니다 (이미 적용됐을 수 있습니다)',
  reauth_required: '다시 로그인한 뒤 시도하세요 (로그인 후 5분 안에만 가능)',
  last_passkey: '마지막 패스키는 폐기할 수 없습니다',
  factors_in_use: '이 통신사·계좌 조합은 이미 다른 계정의 복구 수단입니다',
  already_registered: '이 기기에는 이미 이 계정의 패스키가 있습니다. 다른 인증기를 사용하세요',
  wrong_code: '소지 확인 코드가 맞지 않습니다',
  shipment_state: '거부: 배송 상태가 이미 바뀌었습니다',
  carrier_rejected: '배송업체가 거부했습니다 (상태가 바뀌었거나 기간이 지났거나 연결 실패)',
  superseded: '새 요청을 열어 이전 지갑 요청을 취소했습니다',
};

export const describe = (code: string) => MESSAGES[code] ?? code;

export async function api<T = unknown>(path: string, body?: unknown, headers: Record<string, string> = {}): Promise<T> {
  const response = await fetch(path, body === undefined
    ? { headers }
    : { method: 'POST', headers: { 'Content-Type': 'application/json', ...headers }, body: JSON.stringify(body) });
  const text = await response.text();
  if (!response.ok) {
    let code = `http_${response.status}`;
    try { code = JSON.parse(text).error ?? code; } catch { /* not JSON */ }
    throw new Error(code);
  }
  return (text ? JSON.parse(text) : undefined) as T;
}

/** One status line per page; every action reports success or the rejection code there. */
export function useRunner() {
  const [status, setStatus] = useState<{ ok: boolean; text: string }>({ ok: true, text: '' });
  const run = async (action: () => Promise<string | void>) => {
    setStatus({ ok: true, text: '처리 중…' });
    try {
      setStatus({ ok: true, text: (await action()) || '완료' });
    } catch (error) {
      setStatus({ ok: false, text: describe(error instanceof Error
        ? (error.name === 'InvalidStateError' ? 'already_registered' : error.message)
        : String(error)) });
    }
  };
  return { status, run };
}
