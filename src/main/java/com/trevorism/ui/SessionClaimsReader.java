package com.trevorism.ui;

import com.trevorism.ClaimProperties;
import com.trevorism.TokenVerifier;
import com.trevorism.micronaut.SecurityConstants;
import jakarta.inject.Inject;
import jakarta.inject.Singleton;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

@Singleton
public class SessionClaimsReader {

    private static final Logger log = LoggerFactory.getLogger(SessionClaimsReader.class);

    private final TokenVerifier tokenVerifier;

    @Inject
    public SessionClaimsReader(TokenVerifier tokenVerifier) {
        this.tokenVerifier = tokenVerifier;
    }

    public boolean canVerifySessions() {
        return tokenVerifier.hasUsableKeys();
    }

    public SessionClaims read(String token) {
        if (token == null || token.isBlank()) {
            return null;
        }
        try {
            ClaimProperties claims = tokenVerifier.verify(token);
            if (!SecurityConstants.Claims.EXPECTED_ISSUER.equals(claims.getIssuer())) {
                log.debug("Session token came from another issuer: {}", claims.getIssuer());
                return null;
            }
            return new SessionClaims(claims.getSubject(), claims.getRole(), claims.getPermissions(), claims.getTenant(), claims.getExpiration());
        } catch (Exception e) {
            log.debug("Session token did not verify: {}", e.getMessage());
            return null;
        }
    }
}
