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

import com.fasterxml.jackson.databind.ObjectMapper;
import org.dependencytrack.cache.api.CacheManager;
import org.dependencytrack.plugin.api.ExtensionContext;
import org.dependencytrack.plugin.api.ExtensionTestResult;
import org.dependencytrack.plugin.api.RuntimeConfigurable;
import org.dependencytrack.plugin.api.Testable;
import org.dependencytrack.plugin.api.config.ConfigRegistry;
import org.dependencytrack.plugin.api.config.InvalidRuntimeConfigException;
import org.dependencytrack.plugin.api.config.RuntimeConfig;
import org.dependencytrack.plugin.api.config.RuntimeConfigSpec;
import org.dependencytrack.vulnanalysis.api.VulnAnalyzer;
import org.dependencytrack.vulnanalysis.api.VulnAnalyzerFactory;
import org.dependencytrack.vulnanalysis.api.VulnAnalyzerRequirement;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.EnumSet;
import java.util.Set;

import static com.fasterxml.jackson.databind.DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES;
import static java.util.Objects.requireNonNull;

final class SonatypeGuideVulnAnalyzerFactory implements VulnAnalyzerFactory, RuntimeConfigurable, Testable {

    private static final Logger LOGGER = LoggerFactory.getLogger(SonatypeGuideVulnAnalyzerFactory.class);
    private static final String TEST_PURL_ENCODED = "pkg%3Amaven%2Forg.dependencytrack%2Fnoop%400.0.0";

    private @Nullable ConfigRegistry configRegistry;
    private @Nullable CacheManager cacheManager;
    private @Nullable HttpClient httpClient;
    private @Nullable ObjectMapper objectMapper;

    @Override
    public String extensionName() {
        return "sonatype-guide";
    }

    @Override
    public String displayName() {
        return "Sonatype Guide";
    }

    @Override
    public Class<? extends VulnAnalyzer> extensionClass() {
        return SonatypeGuideVulnAnalyzer.class;
    }

    @Override
    public void init(ExtensionContext context) {
        configRegistry = context.configRegistry();
        cacheManager = context.cacheManager();
        httpClient = context.httpClient();
        objectMapper = new ObjectMapper().disable(FAIL_ON_UNKNOWN_PROPERTIES);
    }

    @Override
    public VulnAnalyzer create() {
        requireNonNull(configRegistry, "configRegistry must not be null");
        requireNonNull(cacheManager, "cacheManager must not be null");
        requireNonNull(httpClient, "httpClient must not be null");
        requireNonNull(objectMapper, "objectMapper must not be null");

        final var config = configRegistry.getRuntimeConfig(SonatypeGuideVulnAnalyzerConfigV1.class);
        if (!config.isEnabled()) {
            throw new IllegalStateException("Analyzer is disabled");
        }

        return new SonatypeGuideVulnAnalyzer(
                cacheManager.getCache("results"),
                httpClient,
                objectMapper,
                config.getApiUrl(),
                config.getUsername(),
                config.getApiToken(),
                config.isAliasSyncEnabled());
    }

    @Override
    public boolean isEnabled() {
        requireNonNull(configRegistry, "configRegistry must not be null");
        return configRegistry
                .getRuntimeConfig(SonatypeGuideVulnAnalyzerConfigV1.class)
                .isEnabled();
    }

    @Override
    public EnumSet<VulnAnalyzerRequirement> analyzerRequirements() {
        return EnumSet.of(VulnAnalyzerRequirement.COMPONENT_PURL);
    }

    @Override
    public RuntimeConfigSpec runtimeConfigSpec() {
        return RuntimeConfigSpec.of(
                new SonatypeGuideVulnAnalyzerConfigV1()
                        .withEnabled(false)
                        .withApiUrl(URI.create("https://api.guide.sonatype.com")),
                config -> {
                    if (!config.isEnabled()) {
                        return;
                    }
                    if (config.getApiUrl() == null) {
                        throw new InvalidRuntimeConfigException("No API URL provided");
                    }
                    if (config.getApiToken() != null && config.getApiToken().isBlank()) {
                        throw new InvalidRuntimeConfigException("API token must not be blank");
                    }
                    if (hasText(config.getUsername()) && !hasText(config.getApiToken())) {
                        throw new InvalidRuntimeConfigException("No API token provided");
                    }
                });
    }

    @Override
    public ExtensionTestResult test(@Nullable RuntimeConfig runtimeConfig) {
        requireNonNull(runtimeConfig, "runtimeConfig must not be null");
        requireNonNull(httpClient, "httpClient must not be null");

        final var config = (SonatypeGuideVulnAnalyzerConfigV1) runtimeConfig;
        final var testResult = ExtensionTestResult.ofChecks("connection", "authentication");

        if (!config.isEnabled()) {
            return testResult;
        }

        if (config.getApiUrl() == null) {
            return testResult.fail("connection", "No API URL provided");
        }

        final String authHeader =
                SonatypeGuideVulnAnalyzer.buildAuthorizationHeader(config.getUsername(), config.getApiToken());
        if (hasText(config.getUsername()) && authHeader == null) {
            return testResult.fail("authentication", "No API token provided");
        }

        final String baseUrl = config.getApiUrl().toString().replaceAll("/+$", "");
        final HttpRequest.Builder requestBuilder = HttpRequest.newBuilder()
                .uri(URI.create("%s/components/vulnerabilities?purl=%s&limit=1".formatted(baseUrl, TEST_PURL_ENCODED)))
                .header("Accept", "application/json")
                .timeout(Duration.ofSeconds(10))
                .GET();
        if (authHeader != null) {
            requestBuilder.header("Authorization", authHeader);
        }

        final HttpRequest request = requestBuilder.build();
        final int statusCode;
        try {
            final HttpResponse<Void> response = httpClient.send(request, HttpResponse.BodyHandlers.discarding());
            statusCode = response.statusCode();
        } catch (IOException e) {
            LOGGER.error("Failed to connect to Sonatype Guide at {}", request.uri(), e);
            return testResult.fail("connection", "Connection failed, check logs for details");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return testResult.fail("connection", "Request was interrupted");
        }

        testResult.pass("connection");

        if (Set.of(200, 402, 404, 429).contains(statusCode)) {
            if (authHeader != null) {
                testResult.pass("authentication");
            }
        } else if (statusCode == 401 || statusCode == 403) {
            testResult.fail("authentication", "Authentication failed with status %d".formatted(statusCode));
        } else {
            testResult.fail("connection", "Unexpected response status %d".formatted(statusCode));
        }

        return testResult;
    }

    private static boolean hasText(@Nullable String value) {
        return value != null && !value.isBlank();
    }
}
