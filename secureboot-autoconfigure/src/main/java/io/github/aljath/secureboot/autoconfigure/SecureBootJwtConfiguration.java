
package io.github.aljath.secureboot.autoconfigure;

import java.util.Collection;

import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimValidator;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;

/**
 * Configures JWT decoding and validation for SecureBoot.
 *
 * <p>Creates a {@link NimbusJwtDecoder} using either the configured
 * JWK Set URI or the issuer's metadata endpoint. Validates the token
 * issuer and, optionally, its audience.</p>
 *
 * <p>A user-provided {@link JwtDecoder} takes precedence over
 * SecureBoot's default decoder.</p>
 */
@Configuration(proxyBeanMethods = false)
public class SecureBootJwtConfiguration {

    /**
     * Creates the JWT configuration.
     */
    public SecureBootJwtConfiguration() {
    }

    /**
     * Creates the default JWT decoder when no custom decoder is registered.
     *
     * <p>The issuer URI is required. If an audience is configured,
     * the decoder also verifies that the JWT audience claim contains
     * the configured value.</p>
     *
     * @param properties SecureBoot configuration properties
     * @return configured JWT decoder
     * @throws IllegalStateException if the issuer URI is missing or blank
     */
    @Bean
    @ConditionalOnMissingBean(JwtDecoder.class)
    public JwtDecoder jwtDecoder(SecureBootProperties properties) {

        String issuerUri = properties.getJwt().getIssuerUri();
        String jwkSetUri = properties.getJwt().getJwkSetUri();

        if (issuerUri == null || issuerUri.isBlank()) {
            throw new IllegalStateException(
                    "SecureBoot requires secureboot.jwt.issuer-uri to be configured."
            );
        }

        NimbusJwtDecoder decoder;

        if (jwkSetUri != null && !jwkSetUri.isBlank()) {
            decoder = NimbusJwtDecoder.withJwkSetUri(jwkSetUri).build();
        } else {
            decoder = NimbusJwtDecoder.withIssuerLocation(issuerUri).build();
        }

        OAuth2TokenValidator<Jwt> defaultValidator =
                JwtValidators.createDefaultWithIssuer(issuerUri);

        String audience = properties.getJwt().getAudience();

        if (audience != null && !audience.isBlank()) {

            OAuth2TokenValidator<Jwt> audienceValidator =
                    new JwtClaimValidator<Collection<String>>(
                            "aud",
                            audiences -> audiences != null
                                    && audiences.contains(audience)
                    );

            decoder.setJwtValidator(
                    new DelegatingOAuth2TokenValidator<>(
                            defaultValidator,
                            audienceValidator
                    )
            );

        } else {
            decoder.setJwtValidator(defaultValidator);
        }

        return decoder;
    }
}
