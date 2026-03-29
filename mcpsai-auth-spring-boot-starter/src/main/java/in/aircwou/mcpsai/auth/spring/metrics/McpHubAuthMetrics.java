package in.aircwou.mcpsai.auth.spring.metrics;

import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.micrometer.core.instrument.Timer;

import java.util.concurrent.TimeUnit;

/**
 * Micrometer metrics for MCP Hub authentication.
 *
 * <p>This class is only instantiated when Micrometer is on the classpath.</p>
 */
public class McpHubAuthMetrics {

    private static final String PREFIX = "mcpsai.auth";

    private final Counter successCounter;
    private final Counter invalidTokenCounter;
    private final Counter userNotFoundCounter;
    private final Counter errorCounter;
    private final Timer validationTimer;
    private final Timer resolutionTimer;

    public McpHubAuthMetrics(MeterRegistry registry) {
        this.successCounter = Counter.builder(PREFIX + ".requests")
                .tag("outcome", "success")
                .description("Successful MCP Hub authentications")
                .register(registry);
        this.invalidTokenCounter = Counter.builder(PREFIX + ".requests")
                .tag("outcome", "invalid_token")
                .description("MCP Hub auth failures due to invalid token")
                .register(registry);
        this.userNotFoundCounter = Counter.builder(PREFIX + ".requests")
                .tag("outcome", "user_not_found")
                .description("MCP Hub auth failures due to user not found")
                .register(registry);
        this.errorCounter = Counter.builder(PREFIX + ".requests")
                .tag("outcome", "error")
                .description("MCP Hub auth internal errors")
                .register(registry);
        this.validationTimer = Timer.builder(PREFIX + ".validation.duration")
                .description("JWT validation duration")
                .register(registry);
        this.resolutionTimer = Timer.builder(PREFIX + ".resolution.duration")
                .description("User resolution duration")
                .register(registry);
    }

    public void recordOutcome(String outcome) {
        switch (outcome) {
            case "success" -> successCounter.increment();
            case "invalid_token" -> invalidTokenCounter.increment();
            case "user_not_found" -> userNotFoundCounter.increment();
            case "error" -> errorCounter.increment();
        }
    }

    public void recordValidationTime(long nanos) {
        validationTimer.record(nanos, TimeUnit.NANOSECONDS);
    }

    public void recordResolutionTime(long nanos) {
        resolutionTimer.record(nanos, TimeUnit.NANOSECONDS);
    }
}
