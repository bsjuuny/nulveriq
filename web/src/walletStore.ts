export type StoredCredential = { privateKey: CryptoKey; sdJwt: string };
export type Address = { recipient: string; address: string };

function open(): Promise<IDBDatabase> {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open('nq-wallet', 1);
    request.onupgradeneeded = () => request.result.createObjectStore('kv');
    request.onsuccess = () => resolve(request.result);
    request.onerror = () => reject(request.error);
  });
}

async function run<T>(mode: IDBTransactionMode, action: (store: IDBObjectStore) => IDBRequest): Promise<T> {
  const db = await open();
  return new Promise<T>((resolve, reject) => {
    const transaction = db.transaction('kv', mode);
    const request = action(transaction.objectStore('kv'));
    transaction.oncomplete = () => { db.close(); resolve(request.result as T); };
    transaction.onerror = () => { db.close(); reject(transaction.error); };
  });
}

export const get = <T>(key: string) => run<T | undefined>('readonly', (store) => store.get(key));
export const put = (key: string, value: unknown) => run<void>('readwrite', (store) => store.put(value, key));
