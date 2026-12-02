/**
 * The baseline signs one Ed25519 credential document. In this presentation
 * model the holder sends all fields plus the same signature every time.
 */
import { ed25519 } from '@noble/curves/ed25519.js'
import { ascii } from '../bbs/ciphersuite'
import type { CredentialFields } from '../credential/credential'

export interface Ed25519Credential {
  fields: CredentialFields
  payload: Uint8Array
  signature: Uint8Array
  publicKey: Uint8Array
}

/** Canonical payload: fixed field order, newline-joined `key:value` lines. */
export function encodePayload(fields: CredentialFields): Uint8Array {
  const lines = Object.entries(fields).map(([k, v]) => `${k}:${v}`)
  return ascii(lines.join('\n'))
}

export function issueEd25519(fields: CredentialFields, secretKey: Uint8Array): Ed25519Credential {
  const payload = encodePayload(fields)
  return {
    fields,
    payload,
    signature: ed25519.sign(payload, secretKey),
    publicKey: ed25519.getPublicKey(secretKey),
  }
}

export function verifyEd25519(payload: Uint8Array, signature: Uint8Array, publicKey: Uint8Array): boolean {
  try {
    return ed25519.verify(signature, payload, publicKey)
  } catch {
    return false
  }
}

export function randomEd25519SecretKey(): Uint8Array {
  return ed25519.utils.randomSecretKey()
}
