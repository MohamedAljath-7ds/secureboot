
package io.github.aljath.secureboot.autoconfigure;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration properties for SecureBoot.
 *
 * <p>Properties use the {@code secureboot} prefix and configure
 * the starter's global enablement and JWT validation settings.</p>
 */
@ConfigurationProperties(prefix = "secureboot")
public class SecureBootProperties {

    private boolean enabled = true;

    private Jwt jwt = new Jwt();

    /**
     * Creates SecureBoot properties with default values.
     */
    public SecureBootProperties() {
    }

    /**
     * Returns whether SecureBoot auto-configuration is enabled.
     *
     * @return {@code true} if SecureBoot is enabled
     */
    public boolean isEnabled() {
        return enabled;
    }

    /**
     * Enables or disables SecureBoot auto-configuration.
     *
     * @param enabled whether SecureBoot should be enabled
     */
    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    /**
     * Returns the JWT configuration.
     *
     * @return JWT configuration properties
     */
    public Jwt getJwt() {
        return jwt;
    }

    /**
     * Sets the JWT configuration.
     *
     * @param jwt JWT configuration properties
     */
    public void setJwt(Jwt jwt) {
        this.jwt = jwt;
    }

    /**
     * Configuration properties for JWT validation.
     */
    public static class Jwt {

        private String issuerUri;

        private String jwkSetUri;

        private String audience;

        /**
         * Creates JWT properties with default values.
         */
        public Jwt() {
        }

        /**
         * Returns the expected JWT issuer URI.
         *
         * @return issuer URI
         */
        public String getIssuerUri() {
            return issuerUri;
        }

        /**
         * Sets the expected JWT issuer URI.
         *
         * @param issuerUri expected issuer URI
         */
        public void setIssuerUri(String issuerUri) {
            this.issuerUri = issuerUri;
        }

        /**
         * Returns the JSON Web Key Set endpoint.
         *
         * @return JWK Set URI
         */
        public String getJwkSetUri() {
            return jwkSetUri;
        }

        /**
         * Sets the JSON Web Key Set endpoint.
         *
         * @param jwkSetUri JWK Set URI
         */
        public void setJwkSetUri(String jwkSetUri) {
            this.jwkSetUri = jwkSetUri;
        }

        /**
         * Returns the expected JWT audience.
         *
         * @return expected audience
         */
        public String getAudience() {
            return audience;
        }

        /**
         * Sets the expected JWT audience.
         *
         * @param audience expected audience
         */
        public void setAudience(String audience) {
            this.audience = audience;
        }
    }
}
