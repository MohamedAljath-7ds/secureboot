package io.github.aljath.secureboot.autoconfigure;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.io.IOException;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;

import com.sun.net.httpserver.HttpServer;

import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;


class SecureBootAutoConfigurationTest {

    private final WebApplicationContextRunner contextRunner =
            new WebApplicationContextRunner()
                    .withUserConfiguration(TestSecurityInfrastructure.class)
                    .withConfiguration(
                            AutoConfigurations.of(
                                    SecureBootAutoConfiguration.class
                            )
                    )
                    .withPropertyValues(
                            "secureboot.jwt.issuer-uri=https://issuer.example.com",
                            "secureboot.jwt.jwk-set-uri=https://issuer.example.com/.well-known/jwks.json"
                    );

    
    @Test
    void shouldCreateDefaultSecurityFilterChain() {

        contextRunner.run(context -> {

            assertThat(context).hasNotFailed();

            assertThat(context)
                    .hasSingleBean(SecurityFilterChain.class);

        });
    }
    
    @Test
    void shouldBackOffWhenCustomSecurityFilterChainExists() {

        contextRunner
            .withUserConfiguration(CustomSecurityConfiguration.class)
            .run(context -> {

                assertThat(context).hasNotFailed();

                assertThat(context)
                        .hasSingleBean(SecurityFilterChain.class);

            });
    }
    
    @Test
    void shouldCreateDefaultJwtDecoder() {

        contextRunner.run(context -> {

            assertThat(context).hasNotFailed();

            assertThat(context)
                    .hasSingleBean(JwtDecoder.class);

        });
    }

    @Test
    void shouldBackOffWhenCustomJwtDecoderExists() {

        contextRunner
            .withUserConfiguration(CustomJwtDecoderConfiguration.class)
            .run(context -> {

                assertThat(context).hasNotFailed();

                assertThat(context)
                        .hasSingleBean(JwtDecoder.class);

            });
    }
    
    @Test
    void shouldFailWhenIssuerUriIsMissing() {

        contextRunner
            .withPropertyValues(
                "secureboot.jwt.issuer-uri="
            )
            .run(context -> {

                assertThat(context).hasFailed();

                assertThat(context.getStartupFailure())
                        .hasRootCauseInstanceOf(IllegalStateException.class)
                        .hasRootCauseMessage(
                            "SecureBoot requires secureboot.jwt.issuer-uri to be configured."
                        );

            });
    }
    
	@Test
	void shouldRejectJwtWithInvalidSignature() {

	    String token = JwtTestKeys.createTokenWithDifferentKey();

	    JwtDecoder decoder = JwtTestKeys.jwtDecoder();

	    assertThatThrownBy(() -> decoder.decode(token))
	            .isInstanceOf(JwtException.class);
	}
    
	@Test
	void shouldRejectJwtWithWrongIssuer() {

	    String token = JwtTestKeys.createTokenWithWrongIssuer();

	    JwtDecoder decoder = JwtTestKeys.jwtDecoder();

	    assertThatThrownBy(() -> decoder.decode(token))
	            .isInstanceOf(JwtException.class);
	}
	
	@Test
	void shouldDecodeValidJwt() {

	    String token = JwtTestKeys.createToken();

	    JwtDecoder decoder = JwtTestKeys.jwtDecoder();

	    Jwt decodedJwt = decoder.decode(token);

	    assertThat(decodedJwt.getSubject())
	            .isEqualTo("secureboot-user");

	    assertThat(decodedJwt.getIssuer().toString())
	            .isEqualTo("https://issuer.example.com");
	}
	
	@Test
	void shouldRejectExpiredJwt() {

	    String token = JwtTestKeys.createExpiredToken();

	    JwtDecoder decoder = JwtTestKeys.jwtDecoder();

	    assertThatThrownBy(() -> decoder.decode(token))
	            .isInstanceOf(JwtException.class);
	}
	
	@Test
	void shouldDecodeJwtUsingSecureBootAutoConfiguredDecoder()
	        throws IOException {

	    HttpServer server = JwtTestKeys.startJwkServer();

	    try {
	        contextRunner
	                .withPropertyValues(
	                        "secureboot.jwt.jwk-set-uri=" + JwtTestKeys.jwkSetUri(server)
	                )
	                .run(context -> {

	                    assertThat(context).hasNotFailed();

	                    JwtDecoder decoder =
	                            context.getBean(JwtDecoder.class);

	                    String token = JwtTestKeys.createToken();

	                    Jwt decodedJwt = decoder.decode(token);

	                    assertThat(decodedJwt.getSubject())
	                            .isEqualTo("secureboot-user");

	                    assertThat(decodedJwt.getIssuer().toString())
	                            .isEqualTo("https://issuer.example.com");
	                });

	    } finally {
	        server.stop(0);
	    }
	}
	
	@Test
	void shouldAcceptJwtWithMatchingAudience() throws IOException {

	    HttpServer server = JwtTestKeys.startJwkServer();

	    try {
	        contextRunner
	                .withPropertyValues(
	                        "secureboot.jwt.jwk-set-uri=" + JwtTestKeys.jwkSetUri(server),
	                        "secureboot.jwt.audience=orders-api"
	                )
	                .run(context -> {

	                    assertThat(context).hasNotFailed();

	                    JwtDecoder decoder =
	                            context.getBean(JwtDecoder.class);

	                    String token = JwtTestKeys.createToken();

	                    Jwt decodedJwt = decoder.decode(token);

	                    assertThat(decodedJwt.getSubject())
	                            .isEqualTo("secureboot-user");
	                });

	    } finally {
	        server.stop(0);
	    }
	}
	
	@Test
	void shouldRejectJwtWithWrongAudience() throws IOException {

	    HttpServer server = JwtTestKeys.startJwkServer();

	    try {
	        contextRunner
	                .withPropertyValues(
	                        "secureboot.jwt.jwk-set-uri=" + JwtTestKeys.jwkSetUri(server),
	                        "secureboot.jwt.audience=orders-api"
	                )
	                .run(context -> {

	                    assertThat(context).hasNotFailed();

	                    JwtDecoder decoder =
	                            context.getBean(JwtDecoder.class);

	                    String token =
	                            JwtTestKeys.createTokenWithWrongAudience();

	                    assertThatThrownBy(() -> decoder.decode(token))
	                            .isInstanceOf(JwtException.class);
	                });

	    } finally {
	        server.stop(0);
	    }
	}
	
	@Test
	void shouldAcceptJwtWithoutAudienceWhenAudienceIsNotConfigured()
	        throws IOException {

	    HttpServer server = JwtTestKeys.startJwkServer();

	    try {
	        contextRunner
	                .withPropertyValues(
	                        "secureboot.jwt.jwk-set-uri=" + JwtTestKeys.jwkSetUri(server)
	                )
	                .run(context -> {

	                    assertThat(context).hasNotFailed();

	                    JwtDecoder decoder =
	                            context.getBean(JwtDecoder.class);

	                    String token =
	                            JwtTestKeys.createTokenWithoutAudience();

	                    Jwt decodedJwt = decoder.decode(token);

	                    assertThat(decodedJwt.getSubject())
	                            .isEqualTo("secureboot-user");
	                });

	    } finally {
	        server.stop(0);
	    }
	}
	
    @Configuration(proxyBeanMethods = false)
    @EnableWebSecurity
    static class TestSecurityInfrastructure {
    }
    
    @Configuration(proxyBeanMethods = false)
    static class CustomSecurityConfiguration {

        @Bean
        SecurityFilterChain customSecurityFilterChain(HttpSecurity http)
                throws Exception {

        	http
            .authorizeHttpRequests(auth -> auth
                .anyRequest().authenticated()
            );

            return http.build();
        }
    }
    
    @Configuration(proxyBeanMethods = false)
    static class CustomJwtDecoderConfiguration {

        @Bean
        JwtDecoder customJwtDecoder() {
            return token -> {
                throw new JwtException("Custom decoder invoked");
            };
        }
    }
    

    
}