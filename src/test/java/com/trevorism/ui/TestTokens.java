package com.trevorism.ui;

import com.trevorism.JwksKeyCache;
import com.trevorism.TokenVerifier;
import com.trevorism.micronaut.SecurityConstants;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Jwks;
import io.jsonwebtoken.security.RsaPublicJwk;

import java.io.IOException;
import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.List;

final class TestTokens {

    static final KeyPair PUBLISHED = Jwts.SIG.RS256.keyPair().build();
    static final KeyPair UNPUBLISHED = Jwts.SIG.RS256.keyPair().build();
    private static final RsaPublicJwk PUBLISHED_JWK = Jwks.builder().key((RSAPublicKey) PUBLISHED.getPublic()).idFromThumbprint().algorithm("RS256").publicKeyUse("sig").build();
    private static final String KEY_SET = "{\"keys\":[" + Jwks.json(PUBLISHED_JWK) + "]}";

    private TestTokens() {
    }

    static SessionClaimsReader reader() {
        return new SessionClaimsReader(new TokenVerifier(new JwksKeyCache(() -> KEY_SET, Clock.systemUTC()), Clock.systemUTC()));
    }

    static SessionClaimsReader readerWithUnreachableKeySet() {
        return new SessionClaimsReader(new TokenVerifier(new JwksKeyCache(() -> {
            throw new IOException("auth is unreachable");
        }, Clock.systemUTC()), Clock.systemUTC()));
    }

    static String token(String subject, String role, long secondsUntilExpiry) {
        return token(subject, role, "CRUDE", null, secondsUntilExpiry, PUBLISHED);
    }

    static String token(String subject, String role, String permissions, String tenant, long secondsUntilExpiry, KeyPair keyPair) {
        return tokenWithIssuer(subject, role, permissions, tenant, secondsUntilExpiry, keyPair, SecurityConstants.Claims.EXPECTED_ISSUER);
    }

    static String tokenWithIssuer(String subject, String role, String permissions, String tenant,
                                  long secondsUntilExpiry, KeyPair keyPair, String issuer) {
        Instant expiration = Instant.now().plusSeconds(secondsUntilExpiry);
        var builder = Jwts.builder()
                .header().keyId(PUBLISHED_JWK.getId()).type(TokenVerifier.ACCESS_TOKEN_TYPE).and()
                .subject(subject)
                .issuer(issuer)
                .audience().add("trevorism.com").and()
                .issuedAt(Date.from(expiration.minusSeconds(900)))
                .expiration(Date.from(expiration));
        if (role != null) {
            builder.claim("role", role);
        }
        if (permissions != null) {
            builder.claim("permissions", permissions);
        }
        if (tenant != null) {
            builder.claim("tenant", tenant);
        }
        return builder.signWith(keyPair.getPrivate(), Jwts.SIG.RS256).compact();
    }

    static String productionShapedToken(String subject, String role) {
        Instant now = Instant.now();
        return Jwts.builder()
                .header().keyId(PUBLISHED_JWK.getId()).type(TokenVerifier.ACCESS_TOKEN_TYPE).and()
                .subject(subject)
                .issuer(SecurityConstants.Claims.EXPECTED_ISSUER)
                .audience().add(List.of("trevorism.com")).and()
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(900)))
                .id("6f1c2a8e-0d4b-4a37-9e55-1b7c3f2d9a10")
                .claim("role", role)
                .claim("dbId", "4856675479584768")
                .claim("entityType", "user")
                .claim("permissions", "CRE")
                .signWith(PUBLISHED.getPrivate(), Jwts.SIG.RS256)
                .compact();
    }

    static String tokenSignedWithTheFormerSharedKey(String subject, String role) {
        return Jwts.builder()
                .subject(subject)
                .issuer(SecurityConstants.Claims.EXPECTED_ISSUER)
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(900)))
                .claim("role", role)
                .signWith(Jwts.SIG.HS512.key().build())
                .compact();
    }
}
