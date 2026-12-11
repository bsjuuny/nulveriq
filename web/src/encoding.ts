export const utf8 = (text: string) => new TextEncoder().encode(text);

export function toB64u(data: ArrayBuffer | Uint8Array): string {
  const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
  let binary = '';
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function fromB64u(text: string): Uint8Array<ArrayBuffer> {
  const binary = atob(text.replace(/-/g, '+').replace(/_/g, '/'));
  return Uint8Array.from(binary, (c) => c.charCodeAt(0));
}

export const sha256 = async (data: Uint8Array<ArrayBuffer>) => new Uint8Array(await crypto.subtle.digest('SHA-256', data));

/** A code carried by hand (or by QR) between the cold wallet and an online page. */
export const packCode = (value: unknown) => toB64u(utf8(JSON.stringify(value)));

export function unpackCode<T>(code: string): T {
  try {
    return JSON.parse(new TextDecoder().decode(fromB64u(code.trim()))) as T;
  } catch {
    throw new Error('코드를 읽을 수 없습니다. 전체를 복사했는지 확인하세요.');
  }
}
