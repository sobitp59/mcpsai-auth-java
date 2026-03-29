package in.aircwou.mcpsai.auth.core;

import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class McpHubRoleMapperTest {

    private McpHubValidatedToken tokenWithRoles(String... roles) {
        return McpHubValidatedToken.builder()
                .subject("s").email("e").rawToken("t").expiry(Instant.now())
                .platformRoles(List.of(roles))
                .build();
    }

    @Test
    void mapsKnownRoles() {
        McpHubRoleMapper mapper = new McpHubRoleMapper(Map.of(
                "mcp-user", "ROLE_MCP_USER",
                "mcp-admin", "ROLE_ADMIN"
        ));

        List<String> result = mapper.mapRoles(tokenWithRoles("mcp-user", "mcp-admin"));
        assertThat(result).containsExactly("ROLE_MCP_USER", "ROLE_ADMIN");
    }

    @Test
    void unmappedRolesPassThrough() {
        McpHubRoleMapper mapper = new McpHubRoleMapper(Map.of("mcp-user", "ROLE_USER"));

        List<String> result = mapper.mapRoles(tokenWithRoles("mcp-user", "other-role"));
        assertThat(result).containsExactly("ROLE_USER", "other-role");
    }

    @Test
    void deduplicatesMappedRoles() {
        // Two different KC roles map to the same local role
        McpHubRoleMapper mapper = new McpHubRoleMapper(Map.of(
                "admin", "ROLE_ADMIN",
                "super-admin", "ROLE_ADMIN"
        ));

        List<String> result = mapper.mapRoles(tokenWithRoles("admin", "super-admin"));
        assertThat(result).containsExactly("ROLE_ADMIN");
    }

    @Test
    void passthroughMapperReturnsAllRolesUnchanged() {
        McpHubRoleMapper mapper = McpHubRoleMapper.passthrough();

        List<String> result = mapper.mapRoles(tokenWithRoles("a", "b", "c"));
        assertThat(result).containsExactly("a", "b", "c");
    }

    @Test
    void emptyRolesReturnsEmptyList() {
        McpHubRoleMapper mapper = new McpHubRoleMapper(Map.of("x", "y"));

        List<String> result = mapper.mapRoles(tokenWithRoles());
        assertThat(result).isEmpty();
    }

    @Test
    void resultIsUnmodifiable() {
        McpHubRoleMapper mapper = McpHubRoleMapper.passthrough();
        List<String> result = mapper.mapRoles(tokenWithRoles("a"));

        assertThat(result).isUnmodifiable();
    }
}
