package io.github.aljath.secureboot.autoconfigure;

import java.io.IOException;

import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Test;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import com.sun.net.httpserver.HttpServer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(properties = {
        "secureboot.jwt.issuer-uri=https://issuer.example.com",
        "secureboot.jwt.audience=orders-api",

        "secureboot.authorization.enabled=false",

        "secureboot.authorization.rules[0].path=/api/admin/**",
        "secureboot.authorization.rules[0].roles[0]=ADMIN"
})
@AutoConfigureMockMvc
public class SecureBootAuthorizationDisabledIntegrationTest {

	
	@Autowired
	private MockMvc mockMvc;

    @Autowired
    private SecureBootAuthorizationProperties authorizationProperties;
	
	private static HttpServer jwkServer;
	
	@DynamicPropertySource
	static void configureProperties(DynamicPropertyRegistry registry) {

	    try {
	        jwkServer = JwtTestKeys.startJwkServer();
	    } catch (IOException exception) {
	        throw new IllegalStateException(
	                "Unable to start test JWKS server", exception
	        );
	    }

	    registry.add(
	            "secureboot.jwt.jwk-set-uri",
	            () -> JwtTestKeys.jwkSetUri(jwkServer)
	    );
	}
	
	  @Test
	    void shouldDisableAuthorizationRules() {
	        assertThat(authorizationProperties.isEnabled()).isFalse();
	    }
	  
	   @Test
	    void shouldAllowUserWhenAuthorizationIsDisabled() throws Exception {

	        String token = JwtTestKeys.createTokenWithRole("user", "USER");

	        mockMvc.perform(get("/api/admin/dashboard")
	                .header("Authorization", "Bearer " + token))
	                .andExpect(status().isOk());
	    }
	
	@AfterAll
	static void stopJwkServer() {
	    if (jwkServer != null) {
	        jwkServer.stop(0);
	    }
	}
}
