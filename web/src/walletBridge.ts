import { WALLET_ORIGIN } from './config';

export type WalletRequest = { type: 'nq-age'; nonce: string } | { type: 'nq-age-zk'; nonce: string } | { type: 'nq-delivery'; orderRef: string };
type ProviderRequest = { type: 'nq-recovery'; nonce: string };

/**
 * Opens the wallet (or a recovery provider) and hands it one request. Messages are accepted only from the window we opened and only
 * from the wallet origin. The wallet learns who is asking from the browser, not from the message body.
 * A new request cancels the previous one, and an answer counts only if it carries this request's id.
 */
let supersede: (() => void) | null = null;

export function askWallet<T>(
  prepare: () => Promise<WalletRequest | ProviderRequest>,
  target: string = WALLET_ORIGIN,
): Promise<T> {
  supersede?.();
  const requestId = crypto.randomUUID();
  const popup = window.open(`${target}/?request=1`, `nq-wallet-${requestId}`, 'width=480,height=720');
  if (!popup) return Promise.reject(new Error('popup_blocked'));
  const prepared = prepare();
  prepared.catch(() => popup.close());

  return new Promise<T>((resolve, reject) => {
    let settled = false;
    const finish = (settle: () => void) => {
      if (settled) return; // a late failure of a cancelled request must not touch the current one
      settled = true;
      window.removeEventListener('message', onMessage);
      clearInterval(closedCheck);
      popup.close();
      if (supersede === cancel) supersede = null;
      settle();
    };
    const cancel = () => finish(() => reject(new Error('superseded')));
    const onMessage = (event: MessageEvent) => {
      if (event.origin !== target || event.source !== popup) return;
      if (event.data?.type === 'nq-ready') {
        prepared.then(
          (request) => { if (!settled) popup.postMessage({ ...request, requestId }, target); },
          (error) => finish(() => reject(error)),
        );
      } else if (event.data?.requestId !== requestId) {
        return;
      } else if (event.data.type === 'nq-result') {
        finish(() => resolve(event.data.result as T));
      } else if (event.data.type === 'nq-refused') {
        finish(() => reject(new Error(String(event.data.reason))));
      }
    };
    const closedCheck = setInterval(() => {
      if (popup.closed) finish(() => prepared.then(() => reject(new Error('wallet_closed')), reject));
    }, 500);
    window.addEventListener('message', onMessage);
    supersede = cancel;
  });
}
