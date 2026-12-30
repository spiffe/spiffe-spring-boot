package io.spiffe.springboot.autoconfigure.web;

import io.spiffe.springboot.web.SpiffePeer;
import io.spiffe.springboot.web.SpiffePeerArgumentResolver;
import io.spiffe.springboot.web.SpiffePeerReactiveArgumentResolver;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnClass;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.method.support.HandlerMethodArgumentResolver;
import org.springframework.web.reactive.config.WebFluxConfigurer;
import org.springframework.web.reactive.result.method.annotation.ArgumentResolverConfigurer;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;

import java.util.List;

/**
 * Resolves {@link SpiffePeer} controller parameters in every web application, with or without a SPIFFE identity.
 * <p>
 * Active in a servlet or reactive web application unless {@code spiffe.enabled} is {@code false}; unlike
 * {@link SpiffeWebAutoConfiguration} it needs no identity source. Without it Spring would bind a {@code @SpiffePeer}
 * parameter by its default rules, a {@code String} from a request parameter of the same name, which any caller can
 * set. The resolvers read only the peer the TLS layer verified: with no SPIFFE identity there is none, so a required
 * parameter fails with 401 and an optional one is {@code null}. In a servlet application it registers a
 * {@link WebMvcConfigurer} adding {@link SpiffePeerArgumentResolver}; in a reactive one a {@link WebFluxConfigurer}
 * adding {@link SpiffePeerReactiveArgumentResolver}. It is also part of the {@code @WebMvcTest} and
 * {@code @WebFluxTest} slices.
 */
@AutoConfiguration
@ConditionalOnWebApplication
@ConditionalOnBooleanProperty(name = "spiffe.enabled", matchIfMissing = true)
public class SpiffePeerResolverAutoConfiguration {

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
    @ConditionalOnClass(WebMvcConfigurer.class)
    static class Servlet {

        @Bean
        WebMvcConfigurer spiffePeerWebMvcConfigurer() {
            return new WebMvcConfigurer() {
                @Override
                public void addArgumentResolvers(List<HandlerMethodArgumentResolver> resolvers) {
                    resolvers.add(new SpiffePeerArgumentResolver());
                }
            };
        }
    }

    @Configuration(proxyBeanMethods = false)
    @ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.REACTIVE)
    @ConditionalOnClass(WebFluxConfigurer.class)
    static class Reactive {

        @Bean
        WebFluxConfigurer spiffePeerWebFluxConfigurer() {
            return new WebFluxConfigurer() {
                @Override
                public void configureArgumentResolvers(ArgumentResolverConfigurer configurer) {
                    configurer.addCustomResolver(new SpiffePeerReactiveArgumentResolver());
                }
            };
        }
    }
}
