import { useState } from 'react';
import { Dump, IssuerRecords, forgeLogin, matchRecords, sharedValues } from './attack';
import { api, useRunner } from './api';
import { SHOPS } from './config';
import { Stolen, openWithCarrierAlone, takeThroughCustodian } from './stolenCarrier';
import { Notice, Status, mount } from './ui';

function Lab() {
  const [dumps, setDumps] = useState<{ a: Dump; b: Dump } | null>(null);
  const [log, setLog] = useState<string[]>([]);
  const [needle, setNeedle] = useState('CANARY');
  const [token, setToken] = useState('');
  const [telecomToken, setTelecomToken] = useState('');
  const [bankToken, setBankToken] = useState('');
  const [carrierToken, setCarrierToken] = useState('');
  const { status, run } = useRunner();
  const write = (line: string) => setLog((lines) => [...lines, line]);

  const leak = () => run(async () => {
    const [a, b] = await Promise.all([api<Dump>('/shop-a/api/lab/dump'), api<Dump>('/shop-b/api/lab/dump')]);
    setDumps({ a, b });
    return '두 판매자의 DB 전체를 가져왔습니다';
  });

  const takeoverLegacy = () => run(async () => {
    const victim = dumps!.a.legacy_users[0];
    const account = await api<{ name: string; address: string }>('/shop-a/api/legacy/recover',
      { phone: victim.PHONE, birthDate: victim.BIRTH_DATE });
    write(`[기존 방식] 유출된 전화번호+생년월일로 계정 탈취 성공: ${account.name}, ${account.address}`);
    return '기존 방식은 뚫렸습니다';
  });

  const takeoverPasskey = () => run(async () => {
    const credential = dumps!.a.credentials?.[0];
    if (!credential) throw new Error('shop-a에 가입한 패스키 계정이 없습니다. 가입 후 다시 유출하세요.');
    try {
      await forgeLogin('shop-a', SHOPS['shop-a'], credential);
    } catch (error) {
      if ((error as Error).message !== 'login_rejected') throw error;
      write('[패스키] 유출된 credential ID와 공개키로 위조 로그인 → 거부됨');
      return '패스키 계정은 막혔습니다';
    }
    throw new Error('위조 로그인이 통과했습니다 (문제)');
  });

  const phishing = () => run(async () => {
    try {
      await navigator.credentials.get({ publicKey: { challenge: crypto.getRandomValues(new Uint8Array(32)), rpId: 'shop-a.localhost' } });
    } catch (error) {
      if ((error as Error).name !== 'SecurityError') throw error;
      write('[피싱] 이 사이트에서 shop-a 패스키 요청 → 브라우저가 SecurityError로 차단');
      return '브라우저가 차단했습니다';
    }
    throw new Error('다른 origin의 요청이 통과했습니다 (문제)');
  });

  const join = () => run(async () => {
    const passkey = sharedValues(dumps!.a, dumps!.b, ['accounts', 'credentials', 'orders', 'recovery_links', 'pending_recoveries']);
    const legacy = sharedValues(dumps!.a, dumps!.b, ['legacy_users']);
    write(`[결합] 패스키 데이터의 공통 값 ${passkey.length}개 ${passkey.join(', ')}`);
    write(`[결합] 기존 방식 데이터의 공통 값 ${legacy.length}개: ${legacy.join(', ')}`);
    return '결합 결과를 기록했습니다 (가입 시각, 접속 IP 같은 단서는 여전히 남을 수 있습니다)';
  });

  const search = () => run(async () => {
    const found = [dumps!.a, dumps!.b].filter((d) => JSON.stringify(d).includes(needle)).length;
    write(`[검색] "${needle}" 가 있는 DB: ${found}개`);
    try {
      await api('/carrier-api/operator/shipments');
      write('[배송업체] 토큰 없이 목록 조회 성공 (문제)');
    } catch (error) {
      write(`[배송업체] 토큰 없이 조회 → ${(error as Error).message}`);
    }
  });

  const steal = (label: string, path: string, operatorToken: string) => run(async () => {
    const { code } = await api<{ code: string }>(path, {}, { 'X-Operator-Token': operatorToken });
    write(`[${label}] 공격자가 얻은 소지 확인 코드: ${code}`);
    return `${label}에 성공했다고 가정합니다`;
  });

  const stealCarrier = async () => {
    const stolen = await api<Stolen>('/carrier-api/lab/steal', undefined, { 'X-Operator-Token': carrierToken });
    if (!stolen.shipments.length) throw new Error('배송 중인 암호문이 없습니다. 판매자에서 주문하고 배송지를 보내세요.');
    return stolen;
  };

  return (
    <main>
      <h1>공격자 실험실</h1>
      <Notice />
      <p className="note">“DB가 통째로 유출됐다”는 상황을 흉내 냅니다. 로컬 실험 전용 기능입니다.</p>
      <Status status={status} />
      <section>
        <h2>1. DB 유출</h2>
        <button onClick={leak}>DB 유출</button>
        {dumps && <pre data-testid="dump">{JSON.stringify({ 'shop-a': dumps.a, 'shop-b': dumps.b }, null, 2)}</pre>}
      </section>
      <section>
        <h2>2. 유출 정보로 공격</h2>
        <button disabled={!dumps} onClick={takeoverLegacy}>기존 방식 계정 탈취</button>
        <button disabled={!dumps} onClick={takeoverPasskey}>패스키 계정 위조 로그인</button>
        <button onClick={phishing}>다른 사이트에서 패스키 요청</button>
        <button disabled={!dumps} onClick={join}>두 DB 결합</button>
      </section>
      <section>
        <h2>3. 주소 찾기</h2>
        <input aria-label="검색어" value={needle} onChange={(e) => setNeedle(e.target.value)} />
        <button disabled={!dumps} onClick={search}>유출 DB에서 검색</button>
        <p className="note">암호화·인코딩된 값은 문자열 검색에 걸리지 않으므로, 검색 결과만으로 안전이 증명되지는 않습니다.</p>
      </section>
      <section>
        <h2>결과</h2>
        <pre data-testid="log">{log.join('\n')}</pre>
      </section>
      <section>
        <h2>계정 복구 공격</h2>
        <p className="note">얻은 코드를 다른 창(시크릿 창)의 판매자 화면 "패스키를 모두 잃었을 때"에 입력해 보세요.</p>
        <input aria-label="통신사 운영 토큰" type="password" autoComplete="off" placeholder="telecomOperatorToken"
          value={telecomToken} onChange={(e) => setTelecomToken(e.target.value)} />
        <input aria-label="은행 운영 토큰" type="password" autoComplete="off" placeholder="bankOperatorToken"
          value={bankToken} onChange={(e) => setBankToken(e.target.value)} />
        <button onClick={() => steal('유심 가로채기', '/telecom-api/hijack', telecomToken)}>유심 가로채기</button>
        <button onClick={() => steal('명의도용 새 계좌', '/bank-api/open-account', bankToken)}>내 명의로 새 계좌 만들기</button>
        <button onClick={() => steal('은행 계정 탈취', '/bank-api/hijack', bankToken)}>등록 계좌까지 탈취</button>
      </section>
      <section>
        <h2>배송업체가 통째로 뚫렸다면</h2>
        <input aria-label="배송업체 토큰" type="password" autoComplete="off" placeholder="carrierOperatorToken"
          value={carrierToken} onChange={(e) => setCarrierToken(e.target.value)} />
        <button onClick={() => run(async () => {
          const { halves, addresses } = await openWithCarrierAlone(await stealCarrier());
          write(`[분산 암호화] 배송업체 DB와 열쇠 파일로 연 것: 열쇠 조각 ${halves}개, 주소 ${addresses}건`);
          return '배송업체 것만으로는 주소가 열리지 않습니다';
        })}>DB와 열쇠 파일 훔치기</button>
        <button onClick={() => run(async () => {
          const { opened, total, refused, address } = await takeThroughCustodian(await stealCarrier());
          write(`[분산 암호화] 보관소 접속 권한까지 훔치면: 암호문 ${total}건 중 ${opened}건의 주소가 열림`
            + (address ? ` (예: ${address})` : '') + (refused ? `, 나머지는 거부(${refused})` : ''));
          return '보관소는 속도를 제한하고 기록할 뿐, 한도 안의 요청은 내어 줍니다';
        })}>접속 권한까지 훔쳐 가져가기</button>
      </section>
      <section>
        <h2>발급자와 판매자의 기록 맞대기</h2>
        <p className="note">판매자가 받은 증명을 몰래 저장하고, 발급자가 발급 기록을 모두 남겨 서로 넘겼다고 가정합니다. 아래 발급자 토큰을 먼저 입력하고, "DB 유출"을 다시 누른 뒤 실행하세요.</p>
        <button disabled={!dumps} onClick={() => run(async () => {
          const records = await api<IssuerRecords>('/issuer-api/lab/records', undefined, { 'X-Operator-Token': token });
          const lines = [...matchRecords('shop-a', dumps!.a, records), ...matchRecords('shop-b', dumps!.b, records)];
          if (!lines.length) throw new Error('저장된 증명이 없습니다. 판매자에서 성인 증명을 한 뒤 DB 유출을 다시 누르세요.');
          lines.forEach(write);
          return `증명 ${lines.length}건을 맞춰 봤습니다`;
        })}>기록 맞대기</button>
      </section>
      <section>
        <h2>발급자 운영: 자격증명 폐기</h2>
        <input aria-label="발급자 토큰" type="password" autoComplete="off" placeholder="발급자 토큰 (.data/secrets.json)"
          value={token} onChange={(e) => setToken(e.target.value)} />
        <button onClick={() => run(async () => {
          const { revoked } = await api<{ revoked: number }>('/issuer-api/revoke', { personaId: 'adult' }, { 'X-Operator-Token': token });
          return `성인 가상 인물의 자격증명 ${revoked}개를 폐기했습니다`;
        })}>성인 자격증명 폐기</button>
      </section>
    </main>
  );
}

mount(<Lab />);
