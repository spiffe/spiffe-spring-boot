package io.spiffe.springboot.jwt;

import java.net.URI;
import java.util.List;
import java.util.Map;

/**
 * The resolver behind {@link SpiffeJwtAudienceResolver#fromHostMap(String, Map)}.
 */
final class HostMapAudienceResolver implements SpiffeJwtAudienceResolver {

    private final List<String> defaultAudience;

    private final Map<String, String> byHost;

    HostMapAudienceResolver(String defaultAudience, Map<String, String> byHost) {
        this.defaultAudience = (defaultAudience == null || defaultAudience.isBlank()) ? List.of()
                : List.of(defaultAudience);
        this.byHost = Map.copyOf(byHost);
    }

    @Override
    public List<String> resolve(URI uri, Object attribute) {
        if (attribute instanceof String explicit && !explicit.isBlank()) {
            return List.of(explicit);
        }
        if (uri != null && uri.getHost() != null) {
            String audience = this.byHost.get(uri.getHost() + ":" + uri.getPort());
            if (audience == null) {
                audience = this.byHost.get(uri.getHost());
            }
            if (audience != null) {
                return List.of(audience);
            }
        }
        return this.defaultAudience;
    }
}
