package io.spiffe.springboot.autoconfigure.diagnostics.internal;

import org.springframework.boot.diagnostics.AbstractFailureAnalyzer;
import org.springframework.boot.diagnostics.FailureAnalysis;

/**
 * Reports a {@link SpiffeStartupException} with its description and action.
 */
public class SpiffeStartupFailureAnalyzer extends AbstractFailureAnalyzer<SpiffeStartupException> {

    @Override
    protected FailureAnalysis analyze(Throwable rootFailure, SpiffeStartupException cause) {
        return new FailureAnalysis(cause.description(), cause.action(), cause);
    }
}
