package in.aircwou.mcpsai.auth.core;

import in.aircwou.mcpsai.auth.core.exception.TokenValidationException;
import in.aircwou.mcpsai.auth.test.McpHubTestJwksServer;
import in.aircwou.mcpsai.auth.test.McpHubTestKeyPair;
import in.aircwou.mcpsai.auth.test.McpHubTestTokenBuilder;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.util.Date;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class DefaultMcpHubTokenValidatorTest {

    private static McpHubTestJwksServer jwksServer;
    private static McpHubTokenValidator validator;

    @BeforeAll
    static void startJwksServer() throws Exception {
        jwksServer = new McpHubTestJwksServer().start();
        validator = McpHubAuthConfig.builder(jwksServer.getJwksUrl(),
                        "http://localhost:" + jwksServer.getPort() + "/realms/mcp-hub")
                .audience("mcp-hub-mcp-server")
                .clientId("mcp-hub-mcp-server")
                .build()
                .buildValidator();
    }

    @AfterAll
    static void stopJwksServer() {
        if (jwksServer != null) jwksServer.close();
    }

    @Test
    void validTokenSucceeds() {
        String token = McpHubTestTokenBuilder.builder()
                .email("alice@example.com")
                .issuer("http://localhost:" + jwksServer.getPort() + "/realms/mcp-hub")
                .realmRoles("mcp-user", "admin")
                .resourceRoles("mcp-hub-mcp-server", "tool-exec")
                .tenantId("tenant-1")
                .build();

        McpHubValidatedToken result = validator.validate(token);

        assertThat(result.getEmail()).isEqualTo("alice@example.com");
        assertThat(result.getPlatformRoles()).containsExactly("mcp-user", "admin");
        assertThat(result.getApiRoles()).containsExactly("tool-exec");
        assertThat(result.getTenantId()).isEqualTo("tenant-1");
        assertThat(result.getSubject()).isNotBlank();
        assertThat(result.getRawToken()).isEqualTo(token);
        assertThat(result.isExpired()).isFalse();
    }

    @Test
    void expiredTokenThrows401() {
        String token = McpHubTestTokenBuilder.builder()
                .issuer("http://localhost:" + jwksServer.getPort() + "/realms/mcp-hub")
                .expired()
                .build();

        assertThatThrownBy(() -> validator.validate(token))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> {
                    TokenValidationException tve = (TokenValidationException) ex;
                    assertThat(tve.getStatusCode()).isEqualTo(401);
                    assertThat(tve.getPublicMessage()).isEqualTo("Invalid or expired token");
                    assertThat(tve.getInternalMessage()).contains("expired");
                });
    }

    @Test
    void wrongIssuerThrows401() {
        String token = McpHubTestTokenBuilder.builder()
                .issuer("http://evil.example.com/realms/mcp-hub")
                .build();

        assertThatThrownBy(() -> validator.validate(token))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> {
                    TokenValidationException tve = (TokenValidationException) ex;
                    assertThat(tve.getInternalMessage()).contains("Issuer mismatch");
                });
    }

    @Test
    void wrongAudienceThrows401() {
        String token = McpHubTestTokenBuilder.builder()
                .issuer("http://localhost:" + jwksServer.getPort() + "/realms/mcp-hub")
                .audience("wrong-audience")
                .build();

        assertThatThrownBy(() -> validator.validate(token))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> {
                    TokenValidationException tve = (TokenValidationException) ex;
                    assertThat(tve.getInternalMessage()).contains("Audience mismatch");
                });
    }

    @Test
    void missingEmailThrows401() {
        // Build a token without an email claim
        McpHubTestKeyPair kp = McpHubTestKeyPair.getInstance();
        String token = McpHubTestTokenBuilder.builder()
                .issuer("http://localhost:" + jwksServer.getPort() + "/realms/mcp-hub")
                .email("will-be-overridden")
                .customClaim("email", null)
                .build();

        // The custom claim override sets email to null; but the builder always sets email.
        // Instead, build manually without email:
        try {
            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                    .keyID(kp.getJwk().getKeyID())
                    .build();
            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                    .subject("sub")
                    .issuer("http://localhost:" + jwksServer.getPort() + "/realms/mcp-hub")
                    .audience("mcp-hub-mcp-server")
                    .expirationTime(new Date(System.currentTimeMillis() + 300_000))
                    .issueTime(new Date())
                    .build();
            SignedJWT jwt = new SignedJWT(header, claims);
            jwt.sign(new com.nimbusds.jose.crypto.RSASSASigner(kp.getPrivateKey()));
            String noEmailToken = jwt.serialize();

            assertThatThrownBy(() -> validator.validate(noEmailToken))
                    .isInstanceOf(TokenValidationException.class)
                    .satisfies(ex -> {
                        TokenValidationException tve = (TokenValidationException) ex;
                        assertThat(tve.getInternalMessage()).contains("email");
                    });
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    @Test
    void garbageTokenThrows401() {
        assertThatThrownBy(() -> validator.validate("not-a-jwt"))
                .isInstanceOf(TokenValidationException.class);
    }

    @Test
    void tenantIdFallsBackToRealmFromIssuer() {
        // Build token without tenant_id claim
        McpHubTestKeyPair kp = McpHubTestKeyPair.getInstance();
        try {
            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                    .keyID(kp.getJwk().getKeyID())
                    .build();
            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                    .subject("sub")
                    .issuer("http://localhost:" + jwksServer.getPort() + "/realms/mcp-hub")
                    .audience("mcp-hub-mcp-server")
                    .expirationTime(new Date(System.currentTimeMillis() + 300_000))
                    .issueTime(new Date())
                    .claim("email", "test@example.com")
                    .build();
            SignedJWT jwt = new SignedJWT(header, claims);
            jwt.sign(new com.nimbusds.jose.crypto.RSASSASigner(kp.getPrivateKey()));

            McpHubValidatedToken result = validator.validate(jwt.serialize());
            assertThat(result.getTenantId()).isEqualTo("mcp-hub");
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }

    @Test
    void publicMessageNeverLeaksInternals() {
        String token = McpHubTestTokenBuilder.builder()
                .issuer("http://evil.example.com/realms/mcp-hub")
                .build();

        assertThatThrownBy(() -> validator.validate(token))
                .isInstanceOf(TokenValidationException.class)
                .satisfies(ex -> {
                    assertThat(ex.getMessage()).isEqualTo("Invalid or expired token");
                    assertThat(ex.getMessage()).doesNotContain("evil.example.com");
                });
    }

    @Test
    void emptyPlatformRolesWhenRealmAccessAbsent() {
        McpHubTestKeyPair kp = McpHubTestKeyPair.getInstance();
        try {
            JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                    .keyID(kp.getJwk().getKeyID())
                    .build();
            JWTClaimsSet claims = new JWTClaimsSet.Builder()
                    .subject("sub")
                    .issuer("http://localhost:" + jwksServer.getPort() + "/realms/mcp-hub")
                    .audience("mcp-hub-mcp-server")
                    .expirationTime(new Date(System.currentTimeMillis() + 300_000))
                    .claim("email", "test@example.com")
                    .build();
            SignedJWT jwt = new SignedJWT(header, claims);
            jwt.sign(new com.nimbusds.jose.crypto.RSASSASigner(kp.getPrivateKey()));

            McpHubValidatedToken result = validator.validate(jwt.serialize());
            assertThat(result.getPlatformRoles()).isEmpty();
            assertThat(result.getApiRoles()).isEmpty();
        } catch (Exception e) {
            throw new RuntimeException(e);
        }
    }
}
