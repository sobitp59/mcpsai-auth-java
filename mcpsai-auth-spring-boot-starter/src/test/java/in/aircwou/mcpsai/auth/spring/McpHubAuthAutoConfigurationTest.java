package in.aircwou.mcpsai.auth.spring;

import in.aircwou.mcpsai.auth.core.McpHubRoleMapper;
import in.aircwou.mcpsai.auth.core.McpHubTokenValidator;
import in.aircwou.mcpsai.auth.core.McpHubUser;
import in.aircwou.mcpsai.auth.core.McpHubUserResolver;
import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

class McpHubAuthAutoConfigurationTest {

    private final ApplicationContextRunner contextRunner = new ApplicationContextRunner()
            .withConfiguration(AutoConfigurations.of(McpHubAuthAutoConfiguration.class));

    @Test
    void createsBeansWhenUserResolverAndPropsPresent() {
        contextRunner
                .withPropertyValues(
                        "mcpsai.auth.jwks-url=http://localhost:8080/jwks",
                        "mcpsai.auth.issuer=http://localhost:8080/realms/test"
                )
                .withBean(McpHubUserResolver.class, () ->
                        (McpHubUserResolver<McpHubUser>) email -> Optional.empty())
                .run(context -> {
                    assertThat(context).hasSingleBean(McpHubTokenValidator.class);
                    assertThat(context).hasSingleBean(McpHubRoleMapper.class);
                    assertThat(context).hasSingleBean(McpHubAuthenticationFilter.class);
                });
    }

    @Test
    void doesNotCreateFilterWhenUserResolverMissing() {
        contextRunner
                .withPropertyValues(
                        "mcpsai.auth.jwks-url=http://localhost:8080/jwks",
                        "mcpsai.auth.issuer=http://localhost:8080/realms/test"
                )
                .run(context -> {
                    assertThat(context).hasSingleBean(McpHubTokenValidator.class);
                    assertThat(context).hasSingleBean(McpHubRoleMapper.class);
                    assertThat(context).doesNotHaveBean(McpHubAuthenticationFilter.class);
                });
    }

    @Test
    void disabledWhenPropertyFalse() {
        contextRunner
                .withPropertyValues(
                        "mcpsai.auth.enabled=false",
                        "mcpsai.auth.jwks-url=http://localhost:8080/jwks",
                        "mcpsai.auth.issuer=http://localhost:8080/realms/test"
                )
                .run(context -> {
                    assertThat(context).doesNotHaveBean(McpHubTokenValidator.class);
                    assertThat(context).doesNotHaveBean(McpHubRoleMapper.class);
                    assertThat(context).doesNotHaveBean(McpHubAuthenticationFilter.class);
                });
    }

    @Test
    void roleMappingsBindFromProperties() {
        contextRunner
                .withPropertyValues(
                        "mcpsai.auth.jwks-url=http://localhost:8080/jwks",
                        "mcpsai.auth.issuer=http://localhost:8080/realms/test",
                        "mcpsai.auth.role-mappings.mcp-user=ROLE_USER",
                        "mcpsai.auth.role-mappings.mcp-admin=ROLE_ADMIN"
                )
                .run(context -> {
                    McpHubRoleMapper mapper = context.getBean(McpHubRoleMapper.class);
                    assertThat(mapper.getMappings())
                            .containsEntry("mcp-user", "ROLE_USER")
                            .containsEntry("mcp-admin", "ROLE_ADMIN");
                });
    }
}
