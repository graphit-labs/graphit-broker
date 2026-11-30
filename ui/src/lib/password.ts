const ALPHABET = 'abcdefghijkmnopqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789'

/** A random temporary password (20 characters, no look-alikes); the Broker needs at least 15. */
export function temporaryPassword(length = 20): string {
  const bytes = crypto.getRandomValues(new Uint8Array(length))
  // 256 % 57 bias is irrelevant for a one-time password the person replaces at first sign-in.
  return Array.from(bytes, (b) => ALPHABET[b % ALPHABET.length]).join('')
}

export const MIN_PASSWORD = 15
