package io.github.aljath.secureboot.autoconfigure;

import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;

@AutoConfiguration
@ConditionalOnProperty(
	    prefix = "secureboot",
	    name = "enabled",
	    havingValue = "true",
	    matchIfMissing = true
	)
@EnableConfigurationProperties({
    SecureBootProperties.class,
    SecureBootAuthorizationProperties.class
})
@Import({
    SecureBootSecurityConfiguration.class,
    SecureBootJwtConfiguration.class
})
public class SecureBootAutoConfiguration {

	@Bean
	public SecureBootAuthorizationValidator secureBootAuthorizationValidator(
	        SecureBootAuthorizationProperties properties) {

	    return new SecureBootAuthorizationValidator(properties);
	}
	
}
