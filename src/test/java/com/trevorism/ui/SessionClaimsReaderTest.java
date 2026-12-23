package com.trevorism.ui;

import com.trevorism.secure.Roles;
import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

class SessionClaimsReaderTest {

    private final SessionClaimsReader reader = TestTokens.reader();

    @Test
    void testReadsClaimsFromValidToken() {
        String token = TestTokens.token("tester", Roles.USER, "RE", "tenant-a", 900, TestTokens.PUBLISHED);

        SessionClaims claims = reader.read(token);

        assertNotNull(claims);
        assertEquals("tester", claims.username());
        assertEquals(Roles.USER, claims.role());
        assertEquals("RE", claims.permissions());
        assertEquals("tenant-a", claims.tenant());
        assertNotNull(claims.expiresAt());
        assertFalse(claims.isAdmin());
    }

    @Test
    void testAdminRolesFlagAdmin() {
        assertTrue(reader.read(TestTokens.token("boss", Roles.ADMIN, 900)).isAdmin());
        assertTrue(reader.read(TestTokens.token("boss", Roles.TENANT_ADMIN, 900)).isAdmin());
        assertFalse(reader.read(TestTokens.token("boss", Roles.SYSTEM, 900)).isAdmin());
    }

    @Test
    void testExpiredTokenIsRejectedBeyondClockSkew() {
        assertNull(reader.read(TestTokens.token("tester", Roles.USER, -300)));
    }

    @Test
    void testTokenSignedByAnUnpublishedKeyIsRejected() {
        assertNull(reader.read(TestTokens.token("tester", Roles.ADMIN, "RE", null, 900, TestTokens.UNPUBLISHED)));
    }

    @Test
    void testTokenSignedWithTheFormerSharedKeyIsRejected() {
        assertNull(reader.read(TestTokens.tokenSignedWithTheFormerSharedKey("tester", Roles.ADMIN)));
    }

    @Test
    void testGarbageIsRejected() {
        assertNull(reader.read(null));
        assertNull(reader.read(""));
        assertNull(reader.read("   "));
        assertNull(reader.read("not.a.jwt"));
    }

    @Test
    void testUnreachableKeySetIsRejectedWithoutThrowing() {
        assertNull(TestTokens.readerWithUnreachableKeySet().read(TestTokens.token("tester", Roles.USER, 900)));
    }

    @Test
    void testKeySetHealthIsReportedSeparatelyFromTokenValidity() {
        assertFalse(reader.canVerifySessions());
        assertNull(reader.read(TestTokens.token("tester", Roles.USER, "RE", null, 900, TestTokens.UNPUBLISHED)));
        assertTrue(reader.canVerifySessions());

        SessionClaimsReader unreachable = TestTokens.readerWithUnreachableKeySet();
        unreachable.read(TestTokens.token("tester", Roles.USER, 900));
        assertFalse(unreachable.canVerifySessions());
    }

    @Test
    void testTokenFromAnotherIssuerIsRejected() {
        String token = TestTokens.tokenWithIssuer("tester", Roles.USER, "RE", null, 900,
                TestTokens.PUBLISHED, "https://evil.example.org");

        assertNull(reader.read(token));
    }

    @Test
    void testProductionShapedTokenIsReadable() {
        SessionClaims claims = reader.read(TestTokens.productionShapedToken("agent", Roles.USER));

        assertNotNull(claims);
        assertEquals("agent", claims.username());
        assertEquals(Roles.USER, claims.role());
        assertEquals("CRE", claims.permissions());
        assertNull(claims.tenant());
        assertNotNull(claims.expiresAt());
    }
}
