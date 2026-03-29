package in.aircwou.mcpsai.auth.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

/**
 * Maps Keycloak realm roles to local role names.
 *
 * <p>Mapped roles are translated to their local equivalent. Unmapped roles pass through
 * unchanged (supports gradual adoption). Output is deduplicated while preserving order.</p>
 *
 * <p>Thread-safe: all state is final and unmodifiable after construction.</p>
 */
public final class McpHubRoleMapper {

    private final Map<String, String> keycloakToLocal;

    /**
     * @param keycloakToLocal mapping from Keycloak role name to local role name
     */
    public McpHubRoleMapper(Map<String, String> keycloakToLocal) {
        this.keycloakToLocal = Collections.unmodifiableMap(new LinkedHashMap<>(keycloakToLocal));
    }

    /**
     * Create a passthrough mapper that returns all roles unchanged.
     */
    public static McpHubRoleMapper passthrough() {
        return new McpHubRoleMapper(Map.of());
    }

    /**
     * Map platform roles from the validated token, applying the configured
     * Keycloak-to-local mappings. Unmapped roles pass through unchanged.
     * Result is deduplicated.
     *
     * @param token the validated token containing platform roles
     * @return mapped and deduplicated role list
     */
    public List<String> mapRoles(McpHubValidatedToken token) {
        LinkedHashSet<String> result = new LinkedHashSet<>();
        for (String kcRole : token.getPlatformRoles()) {
            result.add(keycloakToLocal.getOrDefault(kcRole, kcRole));
        }
        return Collections.unmodifiableList(new ArrayList<>(result));
    }

    /** Returns the configured role mappings. */
    public Map<String, String> getMappings() {
        return keycloakToLocal;
    }
}
