package in.aircwou.mcpsai.auth.core;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * Builder-pattern configuration for the MCP Hub authentication pipeline.
 *
 * <p>Usage:</p>
 * <pre>{@code
 * McpHubAuthConfig config = McpHubAuthConfig.builder("https://kc.example.com/realms/hub/protocol/openid-connect/certs",
 *                                                     "https://kc.example.com/realms/hub")
 *     .audience("mcp-hub-mcp-server")
 *     .roleMapping("mcp-user", "ROLE_MCP_USER")
 *     .build();
 *
 * McpHubTokenValidator validator = config.buildValidator();
 * McpHubRoleMapper roleMapper = config.buildRoleMapper();
 * McpHubAuthPipeline<MyUser> pipeline = config.buildPipeline(myUserResolver);
 * }</pre>
 */
public final class McpHubAuthConfig {

    private final String jwksUrl;
    private final String issuer;
    private final String audience;
    private final String clientId;
    private final String tenantIdClaim;
    private final long clockSkewSeconds;
    private final long jwksCacheTtlSeconds;
    private final Map<String, String> roleMappings;
    private final boolean autoProvision;

    private McpHubAuthConfig(Builder builder) {
        this.jwksUrl = Objects.requireNonNull(builder.jwksUrl, "jwksUrl is required");
        this.issuer = Objects.requireNonNull(builder.issuer, "issuer is required");
        this.audience = builder.audience;
        this.clientId = builder.clientId;
        this.tenantIdClaim = builder.tenantIdClaim;
        this.clockSkewSeconds = builder.clockSkewSeconds;
        this.jwksCacheTtlSeconds = builder.jwksCacheTtlSeconds;
        this.roleMappings = Map.copyOf(builder.roleMappings);
        this.autoProvision = builder.autoProvision;
    }

    /**
     * Create a new builder with the required JWKS URL and issuer.
     *
     * @param jwksUrl Keycloak JWKS endpoint URL
     * @param issuer  expected JWT issuer (exact string match)
     */
    public static Builder builder(String jwksUrl, String issuer) {
        return new Builder(jwksUrl, issuer);
    }

    /** Build a {@link McpHubTokenValidator} from this configuration. */
    public McpHubTokenValidator buildValidator() {
        return new DefaultMcpHubTokenValidator(jwksUrl, issuer, audience,
                clockSkewSeconds, jwksCacheTtlSeconds, clientId, tenantIdClaim);
    }

    /** Build a {@link McpHubRoleMapper} from this configuration. */
    public McpHubRoleMapper buildRoleMapper() {
        return new McpHubRoleMapper(roleMappings);
    }

    /**
     * Build a complete authentication pipeline with the given user resolver.
     *
     * @param userResolver tenant-implemented user resolver
     * @param <T>          the tenant's user type
     * @return a configured pipeline
     */
    public <T extends McpHubUser> McpHubAuthPipeline<T> buildPipeline(
            McpHubUserResolver<T> userResolver) {
        return new McpHubAuthPipeline<>(buildValidator(), userResolver,
                buildRoleMapper(), autoProvision);
    }

    public String getJwksUrl() { return jwksUrl; }
    public String getIssuer() { return issuer; }
    public String getAudience() { return audience; }
    public String getClientId() { return clientId; }
    public String getTenantIdClaim() { return tenantIdClaim; }
    public long getClockSkewSeconds() { return clockSkewSeconds; }
    public long getJwksCacheTtlSeconds() { return jwksCacheTtlSeconds; }
    public Map<String, String> getRoleMappings() { return roleMappings; }
    public boolean isAutoProvision() { return autoProvision; }

    public static final class Builder {
        private final String jwksUrl;
        private final String issuer;
        private String audience;
        private String clientId = "mcp-hub-mcp-server";
        private String tenantIdClaim = "tenant_id";
        private long clockSkewSeconds = 30;
        private long jwksCacheTtlSeconds = 300;
        private final Map<String, String> roleMappings = new LinkedHashMap<>();
        private boolean autoProvision = false;

        private Builder(String jwksUrl, String issuer) {
            this.jwksUrl = jwksUrl;
            this.issuer = issuer;
        }

        /** Set expected JWT audience. If null or blank, audience validation is skipped. */
        public Builder audience(String audience) { this.audience = audience; return this; }

        /** Set Keycloak client ID for resource_access role extraction. Default: {@code mcp-hub-mcp-server}. */
        public Builder clientId(String clientId) { this.clientId = clientId; return this; }

        /** Set custom claim name for tenant ID extraction. Default: {@code tenant_id}. */
        public Builder tenantIdClaim(String claim) { this.tenantIdClaim = claim; return this; }

        /** Set clock skew tolerance in seconds. Default: 30. */
        public Builder clockSkewSeconds(long seconds) { this.clockSkewSeconds = seconds; return this; }

        /** Set JWKS cache TTL in seconds. Default: 300. */
        public Builder jwksCacheTtlSeconds(long seconds) { this.jwksCacheTtlSeconds = seconds; return this; }

        /** Add a single Keycloak role to local role mapping. */
        public Builder roleMapping(String keycloakRole, String localRole) {
            this.roleMappings.put(keycloakRole, localRole);
            return this;
        }

        /** Set all role mappings (replaces any existing). */
        public Builder roleMappings(Map<String, String> mappings) {
            this.roleMappings.clear();
            if (mappings != null) {
                this.roleMappings.putAll(mappings);
            }
            return this;
        }

        /** Enable auto-provisioning of users not found in the local database. Default: false. */
        public Builder autoProvision(boolean enable) { this.autoProvision = enable; return this; }

        /** Build the configuration. Validates required fields. */
        public McpHubAuthConfig build() {
            Objects.requireNonNull(jwksUrl, "jwksUrl is required");
            Objects.requireNonNull(issuer, "issuer is required");
            if (jwksUrl.isBlank()) throw new IllegalArgumentException("jwksUrl must not be blank");
            if (issuer.isBlank()) throw new IllegalArgumentException("issuer must not be blank");
            return new McpHubAuthConfig(this);
        }
    }
}
