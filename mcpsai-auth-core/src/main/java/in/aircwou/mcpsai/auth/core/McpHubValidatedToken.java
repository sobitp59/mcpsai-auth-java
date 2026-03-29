package in.aircwou.mcpsai.auth.core;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * Immutable value object representing a validated and decoded Keycloak JWT.
 *
 * <p>Instances are created by {@link McpHubTokenValidator} after successful validation.
 * All collection fields are unmodifiable. {@link #toString()} never includes the raw token.</p>
 */
public final class McpHubValidatedToken {

    private final String subject;
    private final String email;
    private final String tenantId;
    private final List<String> platformRoles;
    private final List<String> apiRoles;
    private final Instant expiry;
    private final String jti;
    private final String rawToken;
    private final Map<String, Object> additionalClaims;

    private McpHubValidatedToken(Builder builder) {
        this.subject = Objects.requireNonNull(builder.subject, "subject");
        this.email = Objects.requireNonNull(builder.email, "email");
        this.tenantId = builder.tenantId != null ? builder.tenantId : "";
        this.platformRoles = List.copyOf(builder.platformRoles);
        this.apiRoles = List.copyOf(builder.apiRoles);
        this.expiry = Objects.requireNonNull(builder.expiry, "expiry");
        this.jti = builder.jti != null ? builder.jti : "";
        this.rawToken = Objects.requireNonNull(builder.rawToken, "rawToken");
        this.additionalClaims = Collections.unmodifiableMap(new LinkedHashMap<>(builder.additionalClaims));
    }

    /** Keycloak subject ID (JWT {@code sub} claim). */
    public String getSubject() {
        return subject;
    }

    /** User email from JWT {@code email} claim. */
    public String getEmail() {
        return email;
    }

    /** Tenant identifier, from configured claim or extracted from issuer URL. */
    public String getTenantId() {
        return tenantId;
    }

    /** Realm-level roles from {@code realm_access.roles}. */
    public List<String> getPlatformRoles() {
        return platformRoles;
    }

    /** Client-level roles from {@code resource_access.{clientId}.roles}. */
    public List<String> getApiRoles() {
        return apiRoles;
    }

    /** Token expiration instant. */
    public Instant getExpiry() {
        return expiry;
    }

    /** JWT ID ({@code jti} claim), or empty string if absent. */
    public String getJti() {
        return jti;
    }

    /**
     * The original JWT string. Stored for downstream forwarding needs.
     * Never logged by the SDK.
     */
    public String getRawToken() {
        return rawToken;
    }

    /** Full claims map for custom claim access. */
    public Map<String, Object> getAdditionalClaims() {
        return additionalClaims;
    }

    /** Returns {@code true} if the token has expired (ignoring clock skew). */
    public boolean isExpired() {
        return Instant.now().isAfter(expiry);
    }

    /** Returns remaining lifetime in seconds, minimum 0. */
    public long getRemainingLifetimeSeconds() {
        long remaining = expiry.getEpochSecond() - Instant.now().getEpochSecond();
        return Math.max(0, remaining);
    }

    /** Returns {@code true} if the given role appears in either platform or API roles. */
    public boolean hasRole(String role) {
        return platformRoles.contains(role) || apiRoles.contains(role);
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof McpHubValidatedToken that)) return false;
        return subject.equals(that.subject) && email.equals(that.email)
                && jti.equals(that.jti) && expiry.equals(that.expiry);
    }

    @Override
    public int hashCode() {
        return Objects.hash(subject, email, jti, expiry);
    }

    /** Never includes rawToken. */
    @Override
    public String toString() {
        return "McpHubValidatedToken{subject='" + subject + "', email='" + email
                + "', tenantId='" + tenantId + "', expiry=" + expiry + ", jti='" + jti + "'}";
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private String subject;
        private String email;
        private String tenantId;
        private List<String> platformRoles = List.of();
        private List<String> apiRoles = List.of();
        private Instant expiry;
        private String jti;
        private String rawToken;
        private Map<String, Object> additionalClaims = Map.of();

        private Builder() {}

        public Builder subject(String subject) { this.subject = subject; return this; }
        public Builder email(String email) { this.email = email; return this; }
        public Builder tenantId(String tenantId) { this.tenantId = tenantId; return this; }
        public Builder platformRoles(List<String> platformRoles) { this.platformRoles = platformRoles; return this; }
        public Builder apiRoles(List<String> apiRoles) { this.apiRoles = apiRoles; return this; }
        public Builder expiry(Instant expiry) { this.expiry = expiry; return this; }
        public Builder jti(String jti) { this.jti = jti; return this; }
        public Builder rawToken(String rawToken) { this.rawToken = rawToken; return this; }
        public Builder additionalClaims(Map<String, Object> additionalClaims) { this.additionalClaims = additionalClaims; return this; }

        public McpHubValidatedToken build() {
            return new McpHubValidatedToken(this);
        }
    }
}
