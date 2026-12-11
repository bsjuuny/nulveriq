// The library ships no types; only what the wallet uses is declared.
declare module '@digitalbazaar/bbs-signatures' {
  export function deriveProof(options: {
    publicKey: Uint8Array;
    signature: Uint8Array;
    header: Uint8Array;
    messages: Uint8Array[];
    presentationHeader: Uint8Array;
    disclosedMessageIndexes: number[];
    ciphersuite: string;
  }): Promise<Uint8Array>;
}
