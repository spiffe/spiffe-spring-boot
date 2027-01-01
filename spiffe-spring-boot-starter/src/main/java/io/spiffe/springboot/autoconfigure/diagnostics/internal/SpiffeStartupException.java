package io.spiffe.springboot.autoconfigure.diagnostics.internal;

/**
 * Thrown at startup when the starter refuses a configuration, with the description and the action that Spring Boot's
 * failure report shows in place of a stack trace.
 */
public class SpiffeStartupException extends IllegalStateException {

    private static final long serialVersionUID = 1L;

    private final String description;

    private final String action;

    /**
     * Creates the exception.
     *
     * @param message     the short reason, used as the exception message
     * @param description what is refused and why, for the failure report
     * @param action      how to fix it, for the failure report
     */
    public SpiffeStartupException(String message, String description, String action) {
        super(message);
        this.description = description;
        this.action = action;
    }

    /**
     * Returns what is refused and why.
     *
     * @return the description for the failure report
     */
    public String description() {
        return this.description;
    }

    /**
     * Returns how to fix it.
     *
     * @return the action for the failure report
     */
    public String action() {
        return this.action;
    }
}
