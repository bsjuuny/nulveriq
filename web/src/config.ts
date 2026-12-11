export const SHOPS = {
  'shop-a': 'http://shop-a.localhost:5201',
  'shop-b': 'http://shop-b.localhost:5202',
} as const;

export const SHOP_ORIGINS: readonly string[] = Object.values(SHOPS);
export const WALLET_ORIGIN = 'http://wallet.localhost:5203';
export const TELECOM_ORIGIN = 'http://telecom.localhost:5206';
export const BANK_ORIGIN = 'http://bank.localhost:5207';
export const COLD_ORIGIN = 'http://cold.localhost:5208';
