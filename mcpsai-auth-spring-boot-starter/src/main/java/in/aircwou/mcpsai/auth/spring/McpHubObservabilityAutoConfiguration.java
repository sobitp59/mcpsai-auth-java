package in.aircwou.mcpsai.auth.spring;

import in.aircwou.mcpsai.auth.spring.health.McpHubJwksHealthIndicator;
import in.aircwou.mcpsai.auth.spring.metrics.McpHubAuthMetrics;
import io.micrometer.core.instrument.MeterRegistry;
import org.springframework.boot.actuate.health.HealthIndicator;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

/**
 * Auto-configuration for MCP Hub observability (metrics + health).
 *
 * <p>Isolated from {@link McpHubAuthAutoConfiguration} so that micrometer and actuator
 * classes are only loaded when present on the classpath.</p>
 */
@AutoConfiguration(after = McpHubAuthAutoConfiguration.class)
@ConditionalOnProperty(prefix = "mcpsai.auth", name = "enabled", havingValue = "true", matchIfMissing = true)
public class McpHubObservabilityAutoConfiguration {

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(MeterRegistry.class)
    static class MetricsConfiguration {

        @Bean
        @ConditionalOnBean(MeterRegistry.class)
        @ConditionalOnMissingBean(McpHubAuthMetrics.class)
        public McpHubAuthMetrics mcpHubAuthMetrics(MeterRegistry registry) {
            return new McpHubAuthMetrics(registry);
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnClass(HealthIndicator.class)
    static class HealthConfiguration {

        @Bean
        @ConditionalOnMissingBean(McpHubJwksHealthIndicator.class)
        public McpHubJwksHealthIndicator mcpHubJwksHealthIndicator(McpHubAuthProperties props) {
            return new McpHubJwksHealthIndicator(props);
        }
    }
}
