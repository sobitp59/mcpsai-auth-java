package in.aircwou.mcpsai.auth.core;

import in.aircwou.mcpsai.auth.core.exception.AuthPipelineException;
import in.aircwou.mcpsai.auth.core.exception.TokenValidationException;
import in.aircwou.mcpsai.auth.core.exception.UserResolutionException;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class McpHubAuthPipelineTest {

    private McpHubValidatedToken validToken() {
        return McpHubValidatedToken.builder()
                .subject("sub-1")
                .email("alice@example.com")
                .tenantId("tenant-1")
                .platformRoles(List.of("mcp-user"))
                .expiry(Instant.now().plusSeconds(300))
                .rawToken("jwt-string")
                .build();
    }

    @Test
    void happyPath() {
        McpHubTokenValidator validator = mock(McpHubTokenValidator.class);
        when(validator.validate(anyString())).thenReturn(validToken());

        McpHubUser user = McpHubUser.of("user-1", "alice@example.com");
        McpHubUserResolver<McpHubUser> resolver = email -> Optional.of(user);

        McpHubAuthPipeline<McpHubUser> pipeline = new McpHubAuthPipeline<>(
                validator, resolver, McpHubRoleMapper.passthrough(), false);

        McpHubAuthResult<McpHubUser> result = pipeline.authenticate("jwt-string");

        assertThat(result.getUser().getId()).isEqualTo("user-1");
        assertThat(result.getToken().getEmail()).isEqualTo("alice@example.com");
        assertThat(result.getMappedRoles()).containsExactly("mcp-user");
    }

    @Test
    void userNotFoundThrows403() {
        McpHubTokenValidator validator = mock(McpHubTokenValidator.class);
        when(validator.validate(anyString())).thenReturn(validToken());

        McpHubUserResolver<McpHubUser> resolver = email -> Optional.empty();

        McpHubAuthPipeline<McpHubUser> pipeline = new McpHubAuthPipeline<>(
                validator, resolver, McpHubRoleMapper.passthrough(), false);

        assertThatThrownBy(() -> pipeline.authenticate("jwt"))
                .isInstanceOf(UserResolutionException.class)
                .satisfies(ex -> {
                    assertThat(((UserResolutionException) ex).getStatusCode()).isEqualTo(403);
                });
    }

    @Test
    void autoProvisionCreatesUser() {
        McpHubTokenValidator validator = mock(McpHubTokenValidator.class);
        when(validator.validate(anyString())).thenReturn(validToken());

        McpHubUser provisionedUser = McpHubUser.of("new-user", "alice@example.com");
        McpHubUserResolver<McpHubUser> resolver = new McpHubUserResolver<>() {
            @Override
            public Optional<McpHubUser> resolveUser(String email) {
                return Optional.empty();
            }

            @Override
            public McpHubUser provisionUser(McpHubValidatedToken token) {
                return provisionedUser;
            }
        };

        McpHubAuthPipeline<McpHubUser> pipeline = new McpHubAuthPipeline<>(
                validator, resolver, McpHubRoleMapper.passthrough(), true);

        McpHubAuthResult<McpHubUser> result = pipeline.authenticate("jwt");
        assertThat(result.getUser().getId()).isEqualTo("new-user");
    }

    @Test
    void tokenValidationFailurePropagates() {
        McpHubTokenValidator validator = mock(McpHubTokenValidator.class);
        when(validator.validate(anyString()))
                .thenThrow(new TokenValidationException("bad token"));

        McpHubUserResolver<McpHubUser> resolver = email -> Optional.empty();

        McpHubAuthPipeline<McpHubUser> pipeline = new McpHubAuthPipeline<>(
                validator, resolver, McpHubRoleMapper.passthrough(), false);

        assertThatThrownBy(() -> pipeline.authenticate("jwt"))
                .isInstanceOf(TokenValidationException.class);
    }

    @Test
    void unexpectedExceptionWrappedAs500() {
        McpHubTokenValidator validator = mock(McpHubTokenValidator.class);
        when(validator.validate(anyString())).thenThrow(new RuntimeException("boom"));

        McpHubUserResolver<McpHubUser> resolver = email -> Optional.empty();

        McpHubAuthPipeline<McpHubUser> pipeline = new McpHubAuthPipeline<>(
                validator, resolver, McpHubRoleMapper.passthrough(), false);

        assertThatThrownBy(() -> pipeline.authenticate("jwt"))
                .isInstanceOf(AuthPipelineException.class)
                .satisfies(ex -> {
                    assertThat(((AuthPipelineException) ex).getStatusCode()).isEqualTo(500);
                    assertThat(ex.getMessage()).isEqualTo("Internal server error");
                });
    }

    @Test
    void roleMappingApplied() {
        McpHubTokenValidator validator = mock(McpHubTokenValidator.class);
        when(validator.validate(anyString())).thenReturn(validToken());

        McpHubUser user = McpHubUser.of("u", "alice@example.com");
        McpHubUserResolver<McpHubUser> resolver = email -> Optional.of(user);
        McpHubRoleMapper mapper = new McpHubRoleMapper(Map.of("mcp-user", "ROLE_USER"));

        McpHubAuthPipeline<McpHubUser> pipeline = new McpHubAuthPipeline<>(
                validator, resolver, mapper, false);

        McpHubAuthResult<McpHubUser> result = pipeline.authenticate("jwt");
        assertThat(result.getMappedRoles()).containsExactly("ROLE_USER");
    }
}
