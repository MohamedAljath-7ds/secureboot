package io.github.aljath.secureboot.autoconfigure;


import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.test.context.runner.WebApplicationContextRunner;
import static org.assertj.core.api.Assertions.assertThat;
import org.springframework.boot.autoconfigure.security.servlet.SecurityAutoConfiguration;
import org.springframework.boot.autoconfigure.web.servlet.WebMvcAutoConfiguration;

public class SecureBootAuthorizationValidationIntegrationTest {

	@Test
	void shouldStartWithValidAuthorizationConfiguration() {

	     new WebApplicationContextRunner()
	            .withConfiguration(
	            		AutoConfigurations.of(
	            		        SecurityAutoConfiguration.class,
	            		        WebMvcAutoConfiguration.class,
	            		        SecureBootAutoConfiguration.class
	            		)
	            )
	            .withPropertyValues(
	                    "secureboot.jwt.issuer-uri=https://issuer.example.com",
	                    "secureboot.jwt.jwk-set-uri=http://localhost:9999/jwks",
	                    "secureboot.authorization.enabled=true",
	                    "secureboot.authorization.rules[0].path=/api/admin/**",
	                    "secureboot.authorization.rules[0].roles[0]=ADMIN"
	            )
	            .run(context -> {
	                assertThat(context).hasNotFailed();
	            });
	}
	
	@Test
	void shouldFailWhenAuthorizationPathIsBlank() {

		new WebApplicationContextRunner()
	            .withConfiguration(
	            		AutoConfigurations.of(
	            		        SecurityAutoConfiguration.class,
	            		        WebMvcAutoConfiguration.class,
	            		        SecureBootAutoConfiguration.class
	            		)
	            )
	            .withPropertyValues(
	                    "secureboot.jwt.issuer-uri=https://issuer.example.com",
	                    "secureboot.jwt.jwk-set-uri=http://localhost:9999/jwks",
	                    "secureboot.authorization.enabled=true",
	                    "secureboot.authorization.rules[0].path=",
	                    "secureboot.authorization.rules[0].roles[0]=ADMIN"
	            )
	            .run(context -> {
	                assertThat(context).hasFailed();
	                assertThat(context.getStartupFailure())
	                        .hasRootCauseMessage(
	                                "SecureBoot authorization rule path must not be blank."
	                        );
	            });
	}
	
	@Test
	void shouldFailWhenAuthorizationRolesAreMissing() {

	    new WebApplicationContextRunner()
	            .withConfiguration(
	                    AutoConfigurations.of(
	                            SecurityAutoConfiguration.class,
	                            WebMvcAutoConfiguration.class,
	                            SecureBootAutoConfiguration.class
	                    )
	            )
	            .withPropertyValues(
	                    "secureboot.jwt.issuer-uri=https://issuer.example.com",
	                    "secureboot.jwt.jwk-set-uri=http://localhost:9999/jwks",
	                    "secureboot.authorization.enabled=true",
	                    "secureboot.authorization.rules[0].path=/api/admin/**"
	            )
	            .run(context -> {
	                assertThat(context).hasFailed();
	                assertThat(context.getStartupFailure())
	                        .hasRootCauseMessage(
	                                "SecureBoot authorization rule must have at least one role."
	                        );
	            });
	}
	
	@Test
	void shouldFailWhenAuthorizationPathsAreDuplicated() {

	    new WebApplicationContextRunner()
	            .withConfiguration(
	                    AutoConfigurations.of(
	                            SecurityAutoConfiguration.class,
	                            WebMvcAutoConfiguration.class,
	                            SecureBootAutoConfiguration.class
	                    )
	            )
	            .withPropertyValues(
	                    "secureboot.jwt.issuer-uri=https://issuer.example.com",
	                    "secureboot.jwt.jwk-set-uri=http://localhost:9999/jwks",
	                    "secureboot.authorization.enabled=true",
	                    "secureboot.authorization.rules[0].path=/api/admin/**",
	                    "secureboot.authorization.rules[0].roles[0]=ADMIN",
	                    "secureboot.authorization.rules[1].path=/api/admin/**",
	                    "secureboot.authorization.rules[1].roles[0]=USER"
	            )
	            .run(context -> {
	                assertThat(context).hasFailed();
	                assertThat(context.getStartupFailure())
	                        .hasRootCauseMessage(
	                                "Duplicate SecureBoot authorization rule path: /api/admin/**"
	                        );
	            });
	}
	
	@Test
	void shouldFailWhenAuthorizationRoleIsBlank() {

	    new WebApplicationContextRunner()
	            .withConfiguration(
	                    AutoConfigurations.of(
	                            SecurityAutoConfiguration.class,
	                            WebMvcAutoConfiguration.class,
	                            SecureBootAutoConfiguration.class
	                    )
	            )
	            .withPropertyValues(
	                    "secureboot.jwt.issuer-uri=https://issuer.example.com",
	                    "secureboot.jwt.jwk-set-uri=http://localhost:9999/jwks",
	                    "secureboot.authorization.enabled=true",
	                    "secureboot.authorization.rules[0].path=/api/admin/**",
	                    "secureboot.authorization.rules[0].roles[0]="
	            )
	            .run(context -> {
	                assertThat(context).hasFailed();
	                assertThat(context.getStartupFailure())
	                        .hasRootCauseMessage(
	                                "SecureBoot authorization roles must not be blank."
	                        );
	            });
	}
	
	@Test
	void shouldStartWhenAuthorizationIsDisabledAndRulesAreInvalid() {

	    new WebApplicationContextRunner()
	            .withConfiguration(
	                    AutoConfigurations.of(
	                            SecurityAutoConfiguration.class,
	                            WebMvcAutoConfiguration.class,
	                            SecureBootAutoConfiguration.class
	                    )
	            )
	            .withPropertyValues(
	                    "secureboot.jwt.issuer-uri=https://issuer.example.com",
	                    "secureboot.jwt.jwk-set-uri=http://localhost:9999/jwks",
	                    "secureboot.authorization.enabled=false",
	                    "secureboot.authorization.rules[0].path=",
	                    "secureboot.authorization.rules[0].roles[0]="
	            )
	            .run(context -> {
	                assertThat(context).hasNotFailed();
	            });
	}
}
