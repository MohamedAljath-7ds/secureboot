package io.github.aljath.secureboot.autoconfigure;


import org.springframework.boot.context.properties.ConfigurationProperties;

@ConfigurationProperties(prefix = "secureboot")
public class SecureBootProperties {

	private boolean enabled = true;
	
	private Jwt jwt = new Jwt();
	
	public boolean isEnabled() {
	    return enabled;
	}

	public void setEnabled(boolean enabled) {
	    this.enabled = enabled;
	}
	
	public Jwt getJwt() {
	    return jwt;
	}

	public void setJwt(Jwt jwt) {
	    this.jwt = jwt;
	}
	
	public static class Jwt {

	    private String issuerUri;

	    private String jwkSetUri;
	    
	    private String audience;
	    
	    public String getIssuerUri() {
	        return issuerUri;
	    }

	    public void setIssuerUri(String issuerUri) {
	        this.issuerUri = issuerUri;
	    }

	    public String getJwkSetUri() {
	        return jwkSetUri;
	    }

	    public void setJwkSetUri(String jwkSetUri) {
	        this.jwkSetUri = jwkSetUri;
	    }
	    
	    public String getAudience() {
	        return audience;
	    }

	    public void setAudience(String audience) {
	        this.audience = audience;
	    }

	}
	
}
