/**
 * Volly gated-app viewer-token verification — canonical reference
 * implementation. Zero dependencies; runs on Node 18+ (WebCrypto + fetch),
 * and unchanged on Deno, Bun, and edge runtimes.
 *
 * The contract (all four checks, or reject):
 *   1. a token is present
 *   2. its ES256 signature verifies against Volly's published JWKS
 *   3. `aud` equals YOUR app's canonical URL (pass it as `audience`)
 *   4. it is not expired
 *
 * No telemetry, no phone-home: the only network call is fetching Volly's
 * public JWKS, cached in memory for 5 minutes.
 */

const DEFAULT_JWKS_URL = 'https://app.volly.so/.well-known/volly-jwks.json'
const ISSUER = 'https://volly.so'
const JWKS_CACHE_MS = 5 * 60 * 1000
const CLOCK_SKEW_SECONDS = 30

/**
 * Create a verifier bound to your app's audience.
 *
 * @param {{ audience: string, jwksUrl?: string }} options
 *   audience — your app's canonical URL, e.g. "https://acme-crm.volly.so".
 * @returns {(token: string | null | undefined) => Promise<null | {
 *   sub: string, email: string, org_id: string, app_id: string
 * }>} resolves to the viewer's claims, or null when the request must be
 *   rejected (respond 401).
 */
export function createVollyVerifier({ audience, jwksUrl = DEFAULT_JWKS_URL }) {
  if (!audience || !audience.startsWith('https://')) {
    throw new Error("audience must be your app's https:// canonical URL")
  }

  /** @type {{ keys: Map<string, CryptoKey>, fetchedAt: number } | null} */
  let cache = null

  async function keyForKid(kid) {
    if (!cache || Date.now() - cache.fetchedAt > JWKS_CACHE_MS) {
      const response = await fetch(jwksUrl)
      if (!response.ok) {
        throw new Error(`JWKS fetch failed: ${response.status}`)
      }
      const jwks = await response.json()
      const entries = await Promise.all(
        (jwks.keys ?? [])
          .filter((jwk) => jwk.kty === 'EC' && jwk.crv === 'P-256' && jwk.kid)
          .map(async (jwk) => [
            jwk.kid,
            await crypto.subtle.importKey(
              'jwk',
              jwk,
              { name: 'ECDSA', namedCurve: 'P-256' },
              false,
              ['verify']
            ),
          ])
      )
      cache = { keys: new Map(entries), fetchedAt: Date.now() }
    }
    return cache.keys.get(kid) ?? null
  }

  return async function verifyVollyToken(token) {
    try {
      if (!token) {
        return null // check 1: token absent
      }
      const parts = token.split('.')
      if (parts.length !== 3) {
        return null
      }
      const [headerB64, payloadB64, signatureB64] = parts
      const header = JSON.parse(textFromBase64Url(headerB64))
      if (header.alg !== 'ES256' || typeof header.kid !== 'string') {
        return null
      }

      // check 2: signature against the published JWKS
      const key = await keyForKid(header.kid)
      if (!key) {
        return null
      }
      const valid = await crypto.subtle.verify(
        { name: 'ECDSA', hash: 'SHA-256' },
        key,
        bytesFromBase64Url(signatureB64),
        new TextEncoder().encode(`${headerB64}.${payloadB64}`)
      )
      if (!valid) {
        return null
      }

      const payload = JSON.parse(textFromBase64Url(payloadB64))

      // check 3: audience is THIS app
      if (payload.aud !== audience || payload.iss !== ISSUER) {
        return null
      }

      // check 4: not expired (small skew tolerance for clock drift)
      const now = Math.floor(Date.now() / 1000)
      if (typeof payload.exp !== 'number' || payload.exp < now - CLOCK_SKEW_SECONDS) {
        return null
      }

      if (typeof payload.sub !== 'string' || typeof payload.email !== 'string') {
        return null
      }
      return {
        sub: payload.sub,
        email: payload.email,
        org_id: typeof payload.org_id === 'string' ? payload.org_id : '',
        app_id: typeof payload.app_id === 'string' ? payload.app_id : '',
      }
    } catch {
      return null // malformed input, JWKS outage, … — always fail closed
    }
  }
}

function bytesFromBase64Url(value) {
  const base64 = value.replace(/-/g, '+').replace(/_/g, '/')
  const binary = atob(base64.padEnd(base64.length + ((4 - (base64.length % 4)) % 4), '='))
  const bytes = new Uint8Array(binary.length)
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i)
  }
  return bytes
}

function textFromBase64Url(value) {
  return new TextDecoder().decode(bytesFromBase64Url(value))
}
