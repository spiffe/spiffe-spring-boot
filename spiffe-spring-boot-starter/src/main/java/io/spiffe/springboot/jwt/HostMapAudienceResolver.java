package io.spiffe.springboot.jwt;

import java.net.URI;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The resolver behind {@link SpiffeJwtAudienceResolver#fromHostMap(String, Map)}.
 */
final class HostMapAudienceResolver implements SpiffeJwtAudienceResolver {

    private final List<String> defaultAudience;

    private final Map<String, List<String>> byHost;

    HostMapAudienceResolver(String defaultAudience, Map<String, String> byHost) {
        this.defaultAudience = (defaultAudience == null || defaultAudience.isBlank()) ? List.of()
                : List.of(defaultAudience);
        // Map.copyOf first, so a null key or value fails as documented.
        Map<String, List<String>> lists = new HashMap<>();
        Map.copyOf(byHost).forEach((host, audience) -> lists.put(host, List.of(audience)));
        this.byHost = Map.copyOf(lists);
    }

    @Override
    public List<String> resolve(URI uri, Object attribute) {
        if (attribute instanceof String explicit && !explicit.isBlank()) {
            return List.of(explicit);
        }
        if (uri != null && uri.getHost() != null) {
            List<String> byHostAndPort = this.byHost.get(uri.getHost() + ":" + uri.getPort());
            if (byHostAndPort != null) {
                return byHostAndPort;
            }
            List<String> host = this.byHost.get(uri.getHost());
            if (host != null) {
                return host;
            }
        }
        return this.defaultAudience;
    }
}
