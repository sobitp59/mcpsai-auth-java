package in.aircwou.mcpsai.auth.spring;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Configuration properties for MCP Hub authentication.
 *
 * <p>Bind via {@code mcpsai.auth.*} in {@code application.yml} or environment variables.</p>
 */
@ConfigurationProperties(prefix = "mcpsai.auth")
public class McpHubAuthProperties {

    /** Enable/disable the MCP Hub auth filter. Default: true. */
    private boolean enabled = true;

    /** Keycloak JWKS endpoint URL. Required. */
    private String jwksUrl;

    /** Expected JWT issuer (exact string match). Required. */
    private String issuer;

    /** Expected JWT audience. Empty string or null disables audience validation. */
    private String audience = "";

    /** Keycloak client ID for resource_access role extraction. */
    private String clientId = "mcp-hub-mcp-server";

    /** Claim name for tenant ID extraction. */
    private String tenantIdClaim = "tenant_id";

    /** JWKS cache TTL in seconds. */
    private long jwksCacheTtl = 300;

    /** Clock skew tolerance in seconds. */
    private long clockSkew = 30;

    /** Keycloak role name to local role name mappings. */
    private Map<String, String> roleMappings = new LinkedHashMap<>();

    /** Filter order in the security chain. Negative values run before Spring Security defaults. */
    private int filterOrder = -100;

    /** Whether to auto-provision users not found in the local database. */
    private boolean autoProvision = false;

    public boolean isEnabled() { return enabled; }
    public void setEnabled(boolean enabled) { this.enabled = enabled; }

    public String getJwksUrl() { return jwksUrl; }
    public void setJwksUrl(String jwksUrl) { this.jwksUrl = jwksUrl; }

    public String getIssuer() { return issuer; }
    public void setIssuer(String issuer) { this.issuer = issuer; }

    public String getAudience() { return audience; }
    public void setAudience(String audience) { this.audience = audience; }

    public String getClientId() { return clientId; }
    public void setClientId(String clientId) { this.clientId = clientId; }

    public String getTenantIdClaim() { return tenantIdClaim; }
    public void setTenantIdClaim(String tenantIdClaim) { this.tenantIdClaim = tenantIdClaim; }

    public long getJwksCacheTtl() { return jwksCacheTtl; }
    public void setJwksCacheTtl(long jwksCacheTtl) { this.jwksCacheTtl = jwksCacheTtl; }

    public long getClockSkew() { return clockSkew; }
    public void setClockSkew(long clockSkew) { this.clockSkew = clockSkew; }

    public Map<String, String> getRoleMappings() { return roleMappings; }
    public void setRoleMappings(Map<String, String> roleMappings) { this.roleMappings = roleMappings; }

    public int getFilterOrder() { return filterOrder; }
    public void setFilterOrder(int filterOrder) { this.filterOrder = filterOrder; }

    public boolean isAutoProvision() { return autoProvision; }
    public void setAutoProvision(boolean autoProvision) { this.autoProvision = autoProvision; }
}
