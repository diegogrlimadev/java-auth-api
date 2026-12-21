package com.diego.authapi.config;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;
import java.util.List;

@Validated
@ConfigurationProperties(prefix = "app")
public record AppProperties(
        @Valid @NotNull Jwt jwt,
        @Valid @NotNull Session session,
        @Valid @NotNull Cookie cookie,
        @Valid @NotNull Cors cors,
        @Valid @NotNull RateLimit RateLimit
) {
    public record Jwt(@NotBlank String secret, @NotBlank String issuer,
                      @NotBlank String audience, @NotNull Duration accessTokenTtl) {

        @Override
        public String toString() {
            return "Jwt[secret=***]";
        }
    }

    public record Session(@NotNull Duration idleTimeout, @NotNull Duration absoluteTimeout) {
    }

    public record Cookie(@NotBlank String name, boolean secure) {
    }

    public record Cors(@NotEmpty List<String> allowedOrigins) {
    }

    public record RateLimit(@Min(1) int requestsPerMinute, @Min(1) int loginFailures,
                            @Min(1) @Max(100) int accountFailures) {
    }
}
