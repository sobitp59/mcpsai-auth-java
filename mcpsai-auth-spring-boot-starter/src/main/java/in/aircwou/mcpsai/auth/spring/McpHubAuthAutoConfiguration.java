package in.aircwou.mcpsai.auth.spring;

import in.aircwou.mcpsai.auth.core.McpHubAuthConfig;
import in.aircwou.mcpsai.auth.core.McpHubRoleMapper;
import in.aircwou.mcpsai.auth.core.McpHubTokenValidator;
import in.aircwou.mcpsai.auth.core.McpHubUserResolver;
import in.aircwou.mcpsai.auth.spring.metrics.McpHubAuthMetrics;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;

/**
 * Auto-configuration for MCP Hub authentication.
 *
 * <p>Requires the tenant to provide a {@link McpHubUserResolver} bean.
 * If no resolver bean is present, the filter bean will not be created.</p>
 */
@AutoConfiguration
@EnableConfigurationProperties(McpHubAuthProperties.class)
@ConditionalOnProperty(prefix = "mcpsai.auth", name = "enabled", havingValue = "true", matchIfMissing = true)
public class McpHubAuthAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(McpHubTokenValidator.class)
    public McpHubTokenValidator mcpHubTokenValidator(McpHubAuthProperties props) {
        return McpHubAuthConfig.builder(props.getJwksUrl(), props.getIssuer())
                .audience(props.getAudience())
                .clientId(props.getClientId())
                .tenantIdClaim(props.getTenantIdClaim())
                .clockSkewSeconds(props.getClockSkew())
                .jwksCacheTtlSeconds(props.getJwksCacheTtl())
                .build()
                .buildValidator();
    }

    @Bean
    @ConditionalOnMissingBean(McpHubRoleMapper.class)
    public McpHubRoleMapper mcpHubRoleMapper(McpHubAuthProperties props) {
        return new McpHubRoleMapper(props.getRoleMappings());
    }

    @Bean
    @ConditionalOnBean(McpHubUserResolver.class)
    public McpHubAuthenticationFilter mcpHubAuthenticationFilter(
            McpHubTokenValidator validator,
            McpHubRoleMapper roleMapper,
            McpHubUserResolver<?> userResolver,
            McpHubAuthProperties props,
            org.springframework.beans.factory.ObjectProvider<McpHubAuthMetrics> metricsProvider) {
        return new McpHubAuthenticationFilter(
                validator, roleMapper, userResolver,
                props.isAutoProvision(),
                metricsProvider.getIfAvailable());
    }
}
