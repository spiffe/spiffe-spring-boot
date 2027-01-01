package io.spiffe.springboot.autoconfigure.ssl;

/**
 * Thrown at startup when Tomcat would serve a SPIFFE bundle on a Spring Boot version that drops its SSL context.
 */
class SpiffeTomcatBootVersionException extends IllegalStateException {

    private static final long serialVersionUID = 1L;

    private final String bundleName;

    private final String bootVersion;

    SpiffeTomcatBootVersionException(String bundleName, String bootVersion) {
        super("Tomcat cannot serve the SPIFFE bundle \"" + bundleName + "\" on Spring Boot " + bootVersion
                + ", which drops the bundle's SSL context on every SVID rotation, and spiffe.ssl.allowed-ids with it;"
                + " use Spring Boot 4.0.9, 4.1.2 or later");
        this.bundleName = bundleName;
        this.bootVersion = bootVersion;
    }

    String bundleName() {
        return this.bundleName;
    }

    String bootVersion() {
        return this.bootVersion;
    }
}
