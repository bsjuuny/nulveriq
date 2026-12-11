import { useState } from 'react';
import { api, useRunner } from './api';
import { Notice, Status, mount } from './ui';

type Shipment = { id: string; shop: string; orderRef: string; status: string; views: number; expiresAt: string; hasData: boolean };

function Carrier() {
  const [token, setToken] = useState('');
  const [shipments, setShipments] = useState<Shipment[]>([]);
  const [revealed, setRevealed] = useState<Record<string, string>>({});
  const { status, run } = useRunner();
  const auth = { 'X-Operator-Token': token };
  const load = async () => setShipments(await api<Shipment[]>('/api/operator/shipments', undefined, auth));

  return (
    <main>
      <h1>배송업체</h1>
      <Notice />
      <Status status={status} />
      <section>
        <input aria-label="담당자 토큰" type="password" autoComplete="off" placeholder="담당자 토큰 (.data/secrets.json)"
          value={token} onChange={(e) => setToken(e.target.value)} />
        <button onClick={() => run(async () => { setRevealed({}); await load(); })}>배송 목록</button>
      </section>
      <section>
        <table>
          <thead><tr><th>판매자</th><th>주문</th><th>상태</th><th>열람</th><th /></tr></thead>
          <tbody>
            {shipments.map((s) => (
              <tr key={s.id}>
                <td>{s.shop.replace('http://', '').split('.')[0]}</td>
                <td>{s.orderRef.slice(0, 8)}…</td>
                <td>{s.status}{!s.hasData && ' (삭제됨)'}</td>
                <td title="배송·반품 구간마다 3회">{s.views}/3</td>
                <td>
                  <button onClick={() => run(async () => {
                    try {
                      const { address } = await api<{ address: string }>(`/api/operator/shipments/${s.id}/reveal`, {}, auth);
                      setRevealed((r) => ({ ...r, [s.id]: address }));
                    } finally {
                      await load().catch(() => {});
                    }
                  })}>주소 열람</button>
                  <button onClick={() => run(async () => {
                    try {
                      await api(`/api/operator/shipments/${s.id}/${s.status === 'RETURNING' ? 'returned' : 'delivered'}`, {}, auth);
                      setRevealed(({ [s.id]: _, ...rest }) => rest);
                    } finally {
                      await load().catch(() => {}); // a refusal means this row was stale
                    }
                  })}>{s.status === 'RETURNING' ? '회수 완료' : '배송 완료'}</button>
                  {revealed[s.id] && <div data-testid="address">{revealed[s.id]}</div>}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </section>
    </main>
  );
}

mount(<Carrier />);
