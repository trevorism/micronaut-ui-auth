## 2.0.1

Align with Micronaut platform 5.2.11 and micronaut-security-utils 4.0.1: micronaut-security-annotations 5.4.4 and slf4j
2.0.18, the platform's versions.

## 2.0.0

Trust only auth's published key set, with micronaut-security-utils 4.0.0. Breaking: sessions signed with the former shared
HS512 key are refused, and `SessionClaimsReader.isSigningKeyUsable()` is replaced by `canVerifySessions()`, which reports
whether the key set is loaded. The reader no longer takes a `PropertiesProvider`.

When auth refuses a refresh token, cookies are cleared. When auth returns a token this service cannot verify because it holds
no usable keys, `/session` keeps the cookies and `/refresh` answers 500, so an outage of the key set doesn't sign everyone out.

## 1.3.0

Read session tokens with the shared `TokenVerifier` from micronaut-security-utils 3.4.1, so RS256 tokens signed by a key in
auth's published key set are accepted alongside legacy HS512 tokens. Sessions still require issuer `https://trevorism.com`.
`isSigningKeyUsable()` still reports the legacy `signingKey`, because auth issues HS512 access tokens until it moves to RS256.

## 1.2.0

Depend on micronaut-security-utils 3.3.0: routes that require `system` or `admin` refuse tokens that carry a tenant claim unless they set `@Secure(allowTenant = true)`.
Upgrade to Gradle 9.9.4, Micronaut 5.2.30 and Micronaut Security 5.5.4, Gson 2.15.0 and SLF4J 2.0.20.

## 1.1.0

Let logout and refresh accept any content type. Both take no request body, but
Micronaut defaults a POST to consuming JSON, and a browser posts a bodyless
request as form-urlencoded, so both answered 415 and logout silently did nothing.

## 1.0.1

Stop a username containing a space or a comma from breaking the callback, keep
deep links that vue-router produces, and stop an unusable signing key from
deleting refresh tokens.

## 1.0.0

Add the browser session endpoints for Trevorism UI apps: login handoff, callback,
session, refresh and logout, with cookies scoped to the app's own host.

A failed callback now redirects home and clears only the login nonce, so a replayed
callback can no longer sign a user out. The nonce is host-only, so apps sharing a
platform domain no longer overwrite each other's logins.
