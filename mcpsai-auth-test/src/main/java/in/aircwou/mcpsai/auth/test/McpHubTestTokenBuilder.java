package in.aircwou.mcpsai.auth.test;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * Fluent builder for creating test JWTs signed with a test RSA keypair.
 *
 * <p>Usage:</p>
 * <pre>{@code
 * String token = McpHubTestTokenBuilder.builder()
 *     .email("alice@example.com")
 *     .realmRoles("mcp-user", "admin")
 *     .build();
 * }</pre>
 */
public final class McpHubTestTokenBuilder {

    private String subject = "test-subject-" + UUID.randomUUID();
    private String email = "test@example.com";
    private String issuer = "http://localhost:8080/realms/mcp-hub";
    private String audience = "mcp-hub-mcp-server";
    private String tenantId = "test-tenant";
    private List<String> realmRoles = new ArrayList<>(List.of("mcp-user"));
    private final Map<String, List<String>> resourceRoles = new LinkedHashMap<>();
    private Instant issuedAt = Instant.now();
    private Instant expiry = Instant.now().plus(5, ChronoUnit.MINUTES);
    private String jti = UUID.randomUUID().toString();
    private final Map<String, Object> customClaims = new LinkedHashMap<>();
    private McpHubTestKeyPair keyPair = McpHubTestKeyPair.getInstance();

    private McpHubTestTokenBuilder() {}

    public static McpHubTestTokenBuilder builder() {
        return new McpHubTestTokenBuilder();
    }

    public McpHubTestTokenBuilder subject(String subject) { this.subject = subject; return this; }
    public McpHubTestTokenBuilder email(String email) { this.email = email; return this; }
    public McpHubTestTokenBuilder issuer(String issuer) { this.issuer = issuer; return this; }
    public McpHubTestTokenBuilder audience(String audience) { this.audience = audience; return this; }
    public McpHubTestTokenBuilder tenantId(String tenantId) { this.tenantId = tenantId; return this; }

    public McpHubTestTokenBuilder realmRoles(String... roles) {
        this.realmRoles = new ArrayList<>(List.of(roles));
        return this;
    }

    public McpHubTestTokenBuilder resourceRoles(String clientId, String... roles) {
        this.resourceRoles.put(clientId, List.of(roles));
        return this;
    }

    public McpHubTestTokenBuilder expiresIn(Duration duration) {
        this.expiry = Instant.now().plus(duration);
        return this;
    }

    /** Create an already-expired token. */
    public McpHubTestTokenBuilder expired() {
        this.expiry = Instant.now().minusSeconds(60);
        return this;
    }

    public McpHubTestTokenBuilder issuedAt(Instant issuedAt) { this.issuedAt = issuedAt; return this; }
    public McpHubTestTokenBuilder jti(String jti) { this.jti = jti; return this; }
    public McpHubTestTokenBuilder customClaim(String name, Object value) { this.customClaims.put(name, value); return this; }
    public McpHubTestTokenBuilder keyPair(McpHubTestKeyPair keyPair) { this.keyPair = keyPair; return this; }

    /**
     * Build and sign the JWT. Returns the compact serialization (3-part dot-separated string).
     */
    public String build() {
        JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256)
                .keyID(keyPair.getJwk().getKeyID())
                .type(new JOSEObjectType("at+jwt"))
                .build();

        JWTClaimsSet.Builder claims = new JWTClaimsSet.Builder()
                .subject(subject)
                .issuer(issuer)
                .audience(audience)
                .expirationTime(Date.from(expiry))
                .issueTime(Date.from(issuedAt))
                .jwtID(jti)
                .claim("email", email)
                .claim("tenant_id", tenantId)
                .claim("realm_access", Map.of("roles", realmRoles));

        if (!resourceRoles.isEmpty()) {
            Map<String, Object> ra = new LinkedHashMap<>();
            resourceRoles.forEach((clientId, roles) ->
                    ra.put(clientId, Map.of("roles", roles)));
            claims.claim("resource_access", ra);
        }

        customClaims.forEach(claims::claim);

        SignedJWT jwt = new SignedJWT(header, claims.build());
        try {
            jwt.sign(new RSASSASigner(keyPair.getPrivateKey()));
        } catch (JOSEException e) {
            throw new RuntimeException("Failed to sign test JWT", e);
        }
        return jwt.serialize();
    }
}
