/*
 * This file is part of Dependency-Track.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 * SPDX-License-Identifier: Apache-2.0
 * Copyright (c) OWASP Foundation. All Rights Reserved.
 */
package org.dependencytrack.vulnanalysis.sonatypeguide;

import com.github.tomakehurst.wiremock.junit5.WireMockRuntimeInfo;
import com.github.tomakehurst.wiremock.junit5.WireMockTest;
import io.smallrye.config.SmallRyeConfigBuilder;
import org.dependencytrack.cache.api.CacheManager;
import org.dependencytrack.cache.memory.MemoryCacheProvider;
import org.dependencytrack.plugin.api.ExtensionContext;
import org.dependencytrack.plugin.api.ExtensionTestCheck.Status;
import org.dependencytrack.plugin.api.ExtensionTestResult;
import org.dependencytrack.plugin.api.config.ConfigRegistry;
import org.dependencytrack.plugin.api.config.InvalidRuntimeConfigException;
import org.dependencytrack.plugin.api.config.RuntimeConfigSpec;
import org.dependencytrack.plugin.testing.AbstractExtensionFactoryTest;
import org.dependencytrack.plugin.testing.ExtensionContextBuilder;
import org.dependencytrack.plugin.testing.MockConfigRegistry;
import org.dependencytrack.vulnanalysis.api.VulnAnalyzer;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.stubFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.verify;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;
import static org.assertj.core.api.Assertions.assertThatNoException;

class SonatypeGuideVulnAnalyzerFactoryTest
        extends AbstractExtensionFactoryTest<VulnAnalyzer, SonatypeGuideVulnAnalyzerFactory> {

    SonatypeGuideVulnAnalyzerFactoryTest() {
        super(SonatypeGuideVulnAnalyzerFactory.class);
    }

    @Nested
    @WireMockTest
    class TestMethodTest {

        private @Nullable CacheManager cacheManager;
        private @Nullable SonatypeGuideVulnAnalyzerFactory factory;

        @AfterEach
        void afterEach() throws Exception {
            if (factory != null) {
                factory.close();
            }
            if (cacheManager != null) {
                cacheManager.close();
            }
        }

        @ParameterizedTest
        @ValueSource(ints = {200, 402, 404, 429})
        void shouldPassForSuccessStatusCodes(int statusCode, WireMockRuntimeInfo wmRuntimeInfo) {
            stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                    .willReturn(aResponse().withStatus(statusCode)));

            final SonatypeGuideVulnAnalyzerFactory factory = createFactory();
            final SonatypeGuideVulnAnalyzerConfigV1 config = createConfig(wmRuntimeInfo);
            final ExtensionTestResult result = factory.test(config);

            assertThat(result.isFailed()).isFalse();
            assertThat(result.checks())
                    .satisfiesExactly(
                            check -> {
                                assertThat(check.name()).isEqualTo("connection");
                                assertThat(check.status()).isEqualTo(Status.PASSED);
                            },
                            check -> {
                                assertThat(check.name()).isEqualTo("authentication");
                                assertThat(check.status()).isEqualTo(Status.PASSED);
                            });
        }

        @ParameterizedTest
        @ValueSource(ints = {401, 403})
        void shouldFailAuthenticationForUnauthorizedStatusCodes(int statusCode, WireMockRuntimeInfo wmRuntimeInfo) {
            stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                    .willReturn(aResponse().withStatus(statusCode)));

            final SonatypeGuideVulnAnalyzerFactory factory = createFactory();
            final SonatypeGuideVulnAnalyzerConfigV1 config = createConfig(wmRuntimeInfo);
            final ExtensionTestResult result = factory.test(config);

            assertThat(result.isFailed()).isTrue();
            assertThat(result.checks())
                    .satisfiesExactly(
                            check -> {
                                assertThat(check.name()).isEqualTo("connection");
                                assertThat(check.status()).isEqualTo(Status.PASSED);
                            },
                            check -> {
                                assertThat(check.name()).isEqualTo("authentication");
                                assertThat(check.status()).isEqualTo(Status.FAILED);
                                assertThat(check.message()).contains(String.valueOf(statusCode));
                            });
        }

        @Test
        void shouldFailAuthenticationWhenUsernamePresentWithoutToken(WireMockRuntimeInfo wmRuntimeInfo) {
            final SonatypeGuideVulnAnalyzerFactory factory = createFactory();
            final SonatypeGuideVulnAnalyzerConfigV1 config = new SonatypeGuideVulnAnalyzerConfigV1()
                    .withEnabled(true)
                    .withApiUrl(URI.create(wmRuntimeInfo.getHttpBaseUrl()))
                    .withUsername("foo@example.com")
                    .withApiToken("   ");

            final ExtensionTestResult result = factory.test(config);

            assertThat(result.isFailed()).isTrue();
            assertThat(result.checks())
                    .satisfiesExactly(
                            check -> {
                                assertThat(check.name()).isEqualTo("connection");
                                assertThat(check.status()).isEqualTo(Status.SKIPPED);
                            },
                            check -> {
                                assertThat(check.name()).isEqualTo("authentication");
                                assertThat(check.status()).isEqualTo(Status.FAILED);
                                assertThat(check.message()).contains("No API token provided");
                            });
        }

        @Test
        void shouldFailConnectionForUnexpectedStatusCode(WireMockRuntimeInfo wmRuntimeInfo) {
            stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                    .willReturn(aResponse().withStatus(500)));

            final SonatypeGuideVulnAnalyzerFactory factory = createFactory();
            final SonatypeGuideVulnAnalyzerConfigV1 config = createConfig(wmRuntimeInfo);
            final ExtensionTestResult result = factory.test(config);

            assertThat(result.isFailed()).isTrue();
            assertThat(result.checks())
                    .satisfiesExactly(
                            check -> {
                                assertThat(check.name()).isEqualTo("connection");
                                assertThat(check.status()).isEqualTo(Status.FAILED);
                                assertThat(check.message()).contains("500");
                            },
                            check -> {
                                assertThat(check.name()).isEqualTo("authentication");
                                assertThat(check.status()).isEqualTo(Status.SKIPPED);
                            });
        }

        @Test
        void shouldSkipAllChecksWhenDisabled() {
            final SonatypeGuideVulnAnalyzerFactory factory = createFactory();
            final var config = new SonatypeGuideVulnAnalyzerConfigV1().withEnabled(false);

            final ExtensionTestResult result = factory.test(config);

            assertThat(result.isFailed()).isFalse();
            assertThat(result.checks())
                    .satisfiesExactly(
                            check -> {
                                assertThat(check.name()).isEqualTo("connection");
                                assertThat(check.status()).isEqualTo(Status.SKIPPED);
                            },
                            check -> {
                                assertThat(check.name()).isEqualTo("authentication");
                                assertThat(check.status()).isEqualTo(Status.SKIPPED);
                            });
        }

        @Test
        void shouldSkipAuthenticationCheckWhenTokenIsAbsent(WireMockRuntimeInfo wmRuntimeInfo) {
            stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                    .willReturn(aResponse().withStatus(404)));

            final SonatypeGuideVulnAnalyzerFactory factory = createFactory();
            final SonatypeGuideVulnAnalyzerConfigV1 config = new SonatypeGuideVulnAnalyzerConfigV1()
                    .withEnabled(true)
                    .withApiUrl(URI.create(wmRuntimeInfo.getHttpBaseUrl()));

            final ExtensionTestResult result = factory.test(config);

            assertThat(result.isFailed()).isFalse();
            assertThat(result.checks())
                    .satisfiesExactly(
                            check -> {
                                assertThat(check.name()).isEqualTo("connection");
                                assertThat(check.status()).isEqualTo(Status.PASSED);
                            },
                            check -> {
                                assertThat(check.name()).isEqualTo("authentication");
                                assertThat(check.status()).isEqualTo(Status.SKIPPED);
                            });
            verify(getRequestedFor(urlPathEqualTo("/components/vulnerabilities"))
                    .withoutHeader("Authorization")
                    .withQueryParam("purl", equalTo("pkg:maven/org.dependencytrack/noop@0.0.0"))
                    .withQueryParam("limit", equalTo("1")));
        }

        @Test
        void shouldFailConnectionOnConnectionError() {
            final var factory = new SonatypeGuideVulnAnalyzerFactory();
            final var configRegistry = new MockConfigRegistry(Map.of(), factory.runtimeConfigSpec(), null, null);
            factory.init(createExtensionContext(configRegistry));

            final var config = new SonatypeGuideVulnAnalyzerConfigV1()
                    .withEnabled(true)
                    .withApiUrl(URI.create("http://127.0.0.1:1"))
                    .withApiToken("sonatype_pat_test");

            final ExtensionTestResult result = factory.test(config);

            assertThat(result.isFailed()).isTrue();
            assertThat(result.checks())
                    .satisfiesExactly(
                            check -> {
                                assertThat(check.name()).isEqualTo("connection");
                                assertThat(check.status()).isEqualTo(Status.FAILED);
                            },
                            check -> {
                                assertThat(check.name()).isEqualTo("authentication");
                                assertThat(check.status()).isEqualTo(Status.SKIPPED);
                            });
        }

        @Test
        void shouldUseBasicAuthHeaderWhenUsernameIsPresent(WireMockRuntimeInfo wmRuntimeInfo) {
            stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                    .willReturn(aResponse().withStatus(404)));

            final SonatypeGuideVulnAnalyzerFactory factory = createFactory();
            final SonatypeGuideVulnAnalyzerConfigV1 config = new SonatypeGuideVulnAnalyzerConfigV1()
                    .withEnabled(true)
                    .withApiUrl(URI.create(wmRuntimeInfo.getHttpBaseUrl()))
                    .withUsername("foo@example.com")
                    .withApiToken("test-token");

            final ExtensionTestResult result = factory.test(config);
            assertThat(result.isFailed()).isFalse();

            final String expected = "Basic "
                    + Base64.getEncoder().encodeToString("foo@example.com:test-token".getBytes(StandardCharsets.UTF_8));
            verify(getRequestedFor(urlPathEqualTo("/components/vulnerabilities"))
                    .withHeader("Authorization", equalTo(expected)));
        }

        @Test
        void shouldUseBearerAuthHeaderWhenUsernameIsAbsent(WireMockRuntimeInfo wmRuntimeInfo) {
            stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                    .willReturn(aResponse().withStatus(404)));

            final SonatypeGuideVulnAnalyzerFactory factory = createFactory();
            final SonatypeGuideVulnAnalyzerConfigV1 config = new SonatypeGuideVulnAnalyzerConfigV1()
                    .withEnabled(true)
                    .withApiUrl(URI.create(wmRuntimeInfo.getHttpBaseUrl()))
                    .withApiToken("sonatype_pat_test");

            final ExtensionTestResult result = factory.test(config);
            assertThat(result.isFailed()).isFalse();

            verify(getRequestedFor(urlPathEqualTo("/components/vulnerabilities"))
                    .withHeader("Authorization", equalTo("Bearer sonatype_pat_test")));
        }

        @Test
        void shouldPreserveApiUrlPath(WireMockRuntimeInfo wmRuntimeInfo) {
            stubFor(get(urlPathEqualTo("/proxy/components/vulnerabilities"))
                    .willReturn(aResponse().withStatus(404)));

            final SonatypeGuideVulnAnalyzerFactory factory = createFactory();
            final SonatypeGuideVulnAnalyzerConfigV1 config = new SonatypeGuideVulnAnalyzerConfigV1()
                    .withEnabled(true)
                    .withApiUrl(URI.create(wmRuntimeInfo.getHttpBaseUrl() + "/proxy/"))
                    .withApiToken("sonatype_pat_test");

            final ExtensionTestResult result = factory.test(config);
            assertThat(result.isFailed()).isFalse();
        }

        private SonatypeGuideVulnAnalyzerFactory createFactory() {
            factory = new SonatypeGuideVulnAnalyzerFactory();
            final var configRegistry = new MockConfigRegistry(Map.of(), factory.runtimeConfigSpec(), null, null);
            factory.init(createExtensionContext(configRegistry));
            return factory;
        }

        private ExtensionContext createExtensionContext(ConfigRegistry configRegistry) {
            final var cacheProvider = new MemoryCacheProvider(new SmallRyeConfigBuilder().build());
            cacheManager = cacheProvider.create();
            return new ExtensionContextBuilder()
                    .withConfigRegistry(configRegistry)
                    .withCacheManager(cacheManager)
                    .build();
        }

        private SonatypeGuideVulnAnalyzerConfigV1 createConfig(WireMockRuntimeInfo wmRuntimeInfo) {
            return new SonatypeGuideVulnAnalyzerConfigV1()
                    .withEnabled(true)
                    .withApiUrl(URI.create(wmRuntimeInfo.getHttpBaseUrl()))
                    .withApiToken("sonatype_pat_test");
        }
    }

    @Nested
    class RuntimeConfigValidationTest {

        @Test
        void shouldSkipValidationWhenDisabled() {
            try (final var factory = new SonatypeGuideVulnAnalyzerFactory()) {
                final RuntimeConfigSpec spec = factory.runtimeConfigSpec();
                final var config = (SonatypeGuideVulnAnalyzerConfigV1) spec.defaultConfig();

                assertThatNoException().isThrownBy(() -> spec.validator().validate(config));
            }
        }

        @Test
        void shouldRejectConfigWithoutApiUrl() {
            try (final var factory = new SonatypeGuideVulnAnalyzerFactory()) {
                final RuntimeConfigSpec spec = factory.runtimeConfigSpec();
                final var config = (SonatypeGuideVulnAnalyzerConfigV1) spec.defaultConfig();
                config.withEnabled(true).withApiUrl(null);

                assertThatExceptionOfType(InvalidRuntimeConfigException.class)
                        .isThrownBy(() -> spec.validator().validate(config))
                        .withMessageContaining("No API URL provided");
            }
        }

        @Test
        void shouldRejectConfigWithUsernameAndNoApiToken() {
            try (final var factory = new SonatypeGuideVulnAnalyzerFactory()) {
                final RuntimeConfigSpec spec = factory.runtimeConfigSpec();
                final var config = (SonatypeGuideVulnAnalyzerConfigV1) spec.defaultConfig();
                config.withEnabled(true).withUsername("foo@example.com");

                assertThatExceptionOfType(InvalidRuntimeConfigException.class)
                        .isThrownBy(() -> spec.validator().validate(config))
                        .withMessageContaining("No API token provided");
            }
        }

        @Test
        void shouldRejectConfigWithBlankApiToken() {
            try (final var factory = new SonatypeGuideVulnAnalyzerFactory()) {
                final RuntimeConfigSpec spec = factory.runtimeConfigSpec();
                final var config = (SonatypeGuideVulnAnalyzerConfigV1) spec.defaultConfig();
                config.withEnabled(true).withApiToken("   ");

                assertThatExceptionOfType(InvalidRuntimeConfigException.class)
                        .isThrownBy(() -> spec.validator().validate(config))
                        .withMessageContaining("API token must not be blank");
            }
        }

        @Test
        void shouldAcceptConfigWithoutCredentials() {
            try (final var factory = new SonatypeGuideVulnAnalyzerFactory()) {
                final RuntimeConfigSpec spec = factory.runtimeConfigSpec();
                final var config = (SonatypeGuideVulnAnalyzerConfigV1) spec.defaultConfig();
                config.withEnabled(true);

                assertThatNoException().isThrownBy(() -> spec.validator().validate(config));
            }
        }

        @Test
        void shouldAcceptConfigWithBearerToken() {
            try (final var factory = new SonatypeGuideVulnAnalyzerFactory()) {
                final RuntimeConfigSpec spec = factory.runtimeConfigSpec();
                final var config = (SonatypeGuideVulnAnalyzerConfigV1) spec.defaultConfig();
                config.withEnabled(true).withApiToken("sonatype_pat_test");

                assertThatNoException().isThrownBy(() -> spec.validator().validate(config));
            }
        }

        @Test
        void shouldAcceptConfigWithUsernameAndToken() {
            try (final var factory = new SonatypeGuideVulnAnalyzerFactory()) {
                final RuntimeConfigSpec spec = factory.runtimeConfigSpec();
                final var config = (SonatypeGuideVulnAnalyzerConfigV1) spec.defaultConfig();
                config.withEnabled(true).withUsername("foo@example.com").withApiToken("test-token");

                assertThatNoException().isThrownBy(() -> spec.validator().validate(config));
            }
        }
    }
}
