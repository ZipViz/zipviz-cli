import { schnorr } from "@noble/curves/secp256k1.js";
import { bech32 } from "@scure/base";
import { hexToBytes } from "@noble/hashes/utils.js";

/** Whether an x-only key is a point on the curve, so that a signature by it can exist. */
export function liftX(pubkeyHex: string): boolean {
  try {
    schnorr.utils.lift_x(BigInt(`0x${pubkeyHex}`));
    return true;
  } catch {
    return false;
  }
}

export function npubEncode(pubkeyHex: string): string {
  return bech32.encode("npub", bech32.toWords(hexToBytes(pubkeyHex)));
}
