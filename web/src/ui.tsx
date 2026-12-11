import { ReactNode, StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import './style.css';

export const mount = (page: ReactNode) => createRoot(document.getElementById('root')!).render(<StrictMode>{page}</StrictMode>);

export const Status = ({ status }: { status: { ok: boolean; text: string } }) => (
  <p role="status" data-testid="status" data-ok={status.ok} className={`status ${status.ok ? 'ok' : 'bad'}`}>{status.text}</p>
);

export const Notice = () => <p className="note">개념 검증용 데모입니다. 검증된 보안 제품이 아니며 가상 데이터만 입력하세요.</p>;
