package com.trevorism.ui;

import com.trevorism.JwksKeyCache;
import com.trevorism.PropertiesProvider;
import com.trevorism.TokenVerifier;
import com.trevorism.micronaut.SecurityConstants;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.io.Decoders;
import io.jsonwebtoken.security.Jwks;
import io.jsonwebtoken.security.Keys;
import io.jsonwebtoken.security.RsaPublicJwk;

import javax.crypto.SecretKey;
import java.security.KeyPair;
import java.security.interfaces.RSAPublicKey;
import java.time.Clock;
import java.time.Instant;
import java.util.Date;
import java.util.List;

final class TestTokens {

    static final String SIGNING_KEY =
            "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZg==";
    static final String OTHER_SIGNING_KEY =
            "ZmVkY2JhOTg3NjU0MzIxMGZlZGNiYTk4NzY1NDMyMTBmZWRjYmE5ODc2NTQzMjEwZmVkY2JhOTg3NjU0MzIxMA==";
    static final KeyPair PUBLISHED = Jwts.SIG.RS256.keyPair().build();
    static final KeyPair UNPUBLISHED = Jwts.SIG.RS256.keyPair().build();
    private static final RsaPublicJwk PUBLISHED_JWK = Jwks.builder().key((RSAPublicKey) PUBLISHED.getPublic()).idFromThumbprint().algorithm("RS256").publicKeyUse("sig").build();
    private static final String KEY_SET = "{\"keys\":[" + Jwks.json(PUBLISHED_JWK) + "]}";

    private TestTokens() {
    }

    static PropertiesProvider propertiesProvider() {
        return property -> SIGNING_KEY;
    }

    static SessionClaimsReader reader(PropertiesProvider propertiesProvider) {
        String legacySigningKey;
        try {
            legacySigningKey = propertiesProvider.getProperty(SecurityConstants.Config.SIGNING_KEY);
        } catch (RuntimeException e) {
            legacySigningKey = null;
        }
        TokenVerifier tokenVerifier = new TokenVerifier(new JwksKeyCache(() -> KEY_SET, Clock.systemUTC()), legacySigningKey, Clock.systemUTC());
        return new SessionClaimsReader(propertiesProvider, tokenVerifier);
    }

    static String rs256Token(String subject, String role, KeyPair keyPair) {
        Instant now = Instant.now();
        return Jwts.builder()
                .header().keyId(PUBLISHED_JWK.getId()).type(TokenVerifier.ACCESS_TOKEN_TYPE).and()
                .subject(subject)
                .issuer(SecurityConstants.Claims.EXPECTED_ISSUER)
                .audience().add("trevorism.com").and()
                .issuedAt(Date.from(now))
                .expiration(Date.from(now.plusSeconds(900)))
                .claim("role", role)
                .claim("permissions", "CRE")
                .signWith(keyPair.getPrivate(), Jwts.SIG.RS256)
                .compact();
    }

    static String token(String subject, String role, long secondsUntilExpiry) {
        return token(subject, role, "CRUDE", null, secondsUntilExpiry, SIGNING_KEY);
    }

    static String token(String subject, String role, String permissions, String tenant, long secondsUntilExpiry, String signingKey) {
        return tokenWithIssuer(subject, role, permissions, tenant, secondsUntilExpiry, signingKey,
                SecurityConstants.Claims.EXPECTED_ISSUER);
    }

    static String tokenWithIssuer(String subject, String role, String permissions, String tenant,
                                  long secondsUntilExpiry, String signingKey, String issuer) {
        SecretKey key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(signingKey));
        var builder = Jwts.builder()
                .subject(subject)
                .issuer(issuer)
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(secondsUntilExpiry)));
        if (role != null) {
            builder.claim("role", role);
        }
        if (permissions != null) {
            builder.claim("permissions", permissions);
        }
        if (tenant != null) {
            builder.claim("tenant", tenant);
        }
        return builder.signWith(key).compact();
    }

    static String productionShapedToken(String subject, String role) {
        SecretKey key = Keys.hmacShaKeyFor(Decoders.BASE64.decode(SIGNING_KEY));
        return Jwts.builder()
                .subject(subject)
                .issuer(SecurityConstants.Claims.EXPECTED_ISSUER)
                .issuedAt(new Date())
                .expiration(Date.from(Instant.now().plusSeconds(900)))
                .audience().add(List.of("trevorism.com")).and()
                .claim("role", role)
                .claim("dbId", "4856675479584768")
                .claim("entityType", "user")
                .claim("permissions", "CRE")
                .compressWith(Jwts.ZIP.GZIP)
                .signWith(key)
                .compact();
    }
}
