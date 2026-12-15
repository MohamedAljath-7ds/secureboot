
package io.github.aljath.secureboot.autoconfigure;

import java.util.ArrayList;
import java.util.List;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Configuration properties for SecureBoot role-based authorization.
 *
 * <p>Properties use the {@code secureboot.authorization} prefix
 * to configure role claims and endpoint authorization rules.</p>
 */
@ConfigurationProperties(prefix = "secureboot.authorization")
public class SecureBootAuthorizationProperties {

    private boolean enabled = true;

    private String roleClaim = "roles";

    private List<Rule> rules = new ArrayList<>();

    /**
     * Creates authorization properties with default values.
     */
    public SecureBootAuthorizationProperties() {
    }

    /**
     * Returns the configured endpoint authorization rules.
     *
     * @return list of authorization rules
     */
    public List<Rule> getRules() {
        return rules;
    }

    /**
     * Sets the endpoint authorization rules.
     *
     * @param rules list of authorization rules
     */
    public void setRules(List<Rule> rules) {
        this.rules = rules;
    }

    /**
     * Returns the JWT claim used to extract user roles.
     *
     * @return role claim name
     */
    public String getRoleClaim() {
        return roleClaim;
    }

    /**
     * Sets the JWT claim used to extract user roles.
     *
     * @param roleClaim role claim name
     */
    public void setRoleClaim(String roleClaim) {
        this.roleClaim = roleClaim;
    }

    /**
     * Returns whether role-based authorization is enabled.
     *
     * @return {@code true} if authorization is enabled
     */
    public boolean isEnabled() {
        return enabled;
    }

    /**
     * Enables or disables role-based authorization.
     *
     * @param enabled whether authorization should be enabled
     */
    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    /**
     * Represents an endpoint authorization rule.
     *
     * <p>Each rule maps a URL path pattern to the roles
     * permitted to access that endpoint.</p>
     */
    public static class Rule {

        private String path;

        private List<String> roles;

        /**
         * Creates an authorization rule.
         */
        public Rule() {
        }

        /**
         * Returns the endpoint path pattern.
         *
         * @return endpoint path pattern
         */
        public String getPath() {
            return path;
        }

        /**
         * Sets the endpoint path pattern.
         *
         * @param path endpoint path pattern
         */
        public void setPath(String path) {
            this.path = path;
        }

        /**
         * Returns the roles permitted to access the endpoint.
         *
         * @return list of permitted roles
         */
        public List<String> getRoles() {
            return roles;
        }

        /**
         * Sets the roles permitted to access the endpoint.
         *
         * @param roles list of permitted roles
         */
        public void setRoles(List<String> roles) {
            this.roles = roles;
        }
    }
}
