
package io.github.aljath.secureboot.autoconfigure;

import java.util.List;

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

@Configuration(proxyBeanMethods = false)
public class SecureBootJwtConfiguration {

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
                    new JwtClaimValidator<List<String>>(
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
