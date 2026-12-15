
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

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;

import com.sun.net.httpserver.HttpServer;

@SpringBootTest(properties = {
        "secureboot.jwt.issuer-uri=https://issuer.example.com",
        "secureboot.jwt.audience=orders-api",

        "secureboot.authorization.enabled=true",
        "secureboot.authorization.role-claim=roles",

        "secureboot.authorization.rules[0].path=/api/admin/**",
        "secureboot.authorization.rules[0].roles[0]=ADMIN",

        "secureboot.authorization.rules[1].path=/api/user/**",
        "secureboot.authorization.rules[1].roles[0]=USER"
})
@AutoConfigureMockMvc
class SecureBootSecurityIntegrationTest {

    @Autowired
    private MockMvc mockMvc;
    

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
    void shouldReturn401WhenJwtIsMissing() throws Exception {

        mockMvc.perform(get("/api/admin/dashboard"))
                .andExpect(status().isUnauthorized());
    }
    
    @Test
    void shouldAllowAdminToAccessAdminEndpoint() throws Exception {

        String token = JwtTestKeys.createTokenWithRole("admin", "ADMIN");

        mockMvc.perform(get("/api/admin/dashboard")
                .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(content().string("Admin access granted"));
    }
    
    @Test
    void shouldForbidUserFromAccessingAdminEndpoint() throws Exception {

        String token = JwtTestKeys.createTokenWithRole("user", "USER");

        mockMvc.perform(get("/api/admin/dashboard")
                .header("Authorization", "Bearer " + token))
                .andExpect(status().isForbidden());
    }
    
    @Test
    void shouldAllowUserToAccessUserEndpoint() throws Exception {

        String token = JwtTestKeys.createTokenWithRole("user", "USER");

        mockMvc.perform(get("/api/user/profile")
                .header("Authorization", "Bearer " + token))
                .andExpect(status().isOk())
                .andExpect(content().string("User access granted"));
    }
    
    @Test
    void shouldForbidAdminFromAccessingUserEndpoint() throws Exception {

        String token = JwtTestKeys.createTokenWithRole("admin", "ADMIN");

        mockMvc.perform(get("/api/user/profile")
                .header("Authorization", "Bearer " + token))
                .andExpect(status().isForbidden());
    }
  
    @Test
    void shouldRejectJwtWithInvalidSignature() throws Exception {

        String token = JwtTestKeys.createTokenWithDifferentKey();

        mockMvc.perform(get("/api/admin/dashboard")
                .header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized());
    }
    
    @Test
    void shouldRejectJwtWithWrongIssuer() throws Exception {

        String token = JwtTestKeys.createTokenWithWrongIssuer();

        mockMvc.perform(get("/api/admin/dashboard")
                .header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized());
    }
    
    @Test
    void shouldRejectJwtWithWrongAudience() throws Exception {

        String token = JwtTestKeys.createTokenWithWrongAudience();

        mockMvc.perform(get("/api/admin/dashboard")
                .header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized());
    }
    
    @Test
    void shouldRejectExpiredJwt() throws Exception {

        String token = JwtTestKeys.createExpiredToken();

        mockMvc.perform(get("/api/admin/dashboard")
                .header("Authorization", "Bearer " + token))
                .andExpect(status().isUnauthorized());
    }
    
    @Test
    void shouldRequireAuthenticationWhenAuthorizationIsDisabled() throws Exception {

        mockMvc.perform(get("/api/admin/dashboard"))
                .andExpect(status().isUnauthorized());
    }
    
 
    
  
    
    @AfterAll
    static void stopJwkServer() {

        if (jwkServer != null) {
            jwkServer.stop(0);
        }
    }
}
