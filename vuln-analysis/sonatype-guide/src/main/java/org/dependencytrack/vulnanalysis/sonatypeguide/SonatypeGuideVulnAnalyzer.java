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

import com.fasterxml.jackson.databind.JavaType;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.type.TypeFactory;
import com.github.packageurl.MalformedPackageURLException;
import com.github.packageurl.PackageURL;
import org.cyclonedx.proto.v1_7.Bom;
import org.cyclonedx.proto.v1_7.Component;
import org.cyclonedx.proto.v1_7.Property;
import org.cyclonedx.proto.v1_7.Vulnerability;
import org.cyclonedx.proto.v1_7.VulnerabilityAffects;
import org.dependencytrack.cache.api.Cache;
import org.dependencytrack.vulnanalysis.api.RetryableVulnAnalysisException;
import org.dependencytrack.vulnanalysis.api.VulnAnalyzer;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpResponse.BodyHandlers;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Gatherers;

import static java.util.Objects.requireNonNull;

final class SonatypeGuideVulnAnalyzer implements VulnAnalyzer {

    private static final Logger LOGGER = LoggerFactory.getLogger(SonatypeGuideVulnAnalyzer.class);
    private static final JavaType REPORTED_VULNS_TYPE =
            TypeFactory.defaultInstance().constructCollectionType(List.class, GuideVulnerability.class);
    private static final int PAGE_SIZE = 100;
    private static final int CACHE_LOOKUP_BATCH_SIZE = 500;
    private static final int CACHE_WRITE_BATCH_SIZE = 50;
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(10);
    private static final Set<String> SUPPORTED_PURL_TYPES = Set.of(
            "cargo",
            "cocoapods",
            "composer",
            "conan",
            "conda",
            "cran",
            "gem",
            "golang",
            "maven",
            "npm",
            "nuget",
            "pypi",
            "rpm",
            "swift");

    private final Cache resultsCache;
    private final HttpClient httpClient;
    private final ObjectMapper objectMapper;
    private final String apiUrl;
    private final @Nullable String authHeaderValue;
    private final boolean aliasSyncEnabled;

    SonatypeGuideVulnAnalyzer(
            Cache resultsCache,
            HttpClient httpClient,
            ObjectMapper objectMapper,
            URI apiUrl,
            @Nullable String username,
            @Nullable String apiToken,
            boolean aliasSyncEnabled) {
        this.resultsCache = requireNonNull(resultsCache, "resultsCache must not be null");
        this.httpClient = requireNonNull(httpClient, "httpClient must not be null");
        this.objectMapper = requireNonNull(objectMapper, "objectMapper must not be null");
        this.apiUrl =
                requireNonNull(apiUrl, "apiUrl must not be null").toString().replaceAll("/+$", "");
        this.authHeaderValue = buildAuthorizationHeader(username, apiToken);
        this.aliasSyncEnabled = aliasSyncEnabled;
    }

    static @Nullable String buildAuthorizationHeader(@Nullable String username, @Nullable String apiToken) {
        if (apiToken == null || apiToken.isBlank()) {
            return null;
        }
        if (username != null && !username.isBlank()) {
            final String basicAuthCredentials = Base64.getEncoder()
                    .encodeToString("%s:%s".formatted(username, apiToken).getBytes(StandardCharsets.UTF_8));
            return "Basic " + basicAuthCredentials;
        }
        return "Bearer " + apiToken;
    }

    @Override
    public Bom analyze(Bom bom) throws InterruptedException {
        final Map<String, Set<String>> bomRefsByPurl = collectAnalyzablePurls(bom);
        if (bomRefsByPurl.isEmpty()) {
            LOGGER.debug("No analyzable PURLs found; Skipping analysis");
            return Bom.getDefaultInstance();
        }

        final var reportedVulnsByPurl = new HashMap<String, List<GuideVulnerability>>(bomRefsByPurl.size());
        final var purlsToAnalyze = new LinkedHashSet<>(bomRefsByPurl.keySet());

        for (final var purlBatch : (Iterable<List<String>>) () -> bomRefsByPurl.keySet().stream()
                .gather(Gatherers.windowFixed(CACHE_LOOKUP_BATCH_SIZE))
                .iterator()) {
            if (Thread.interrupted()) {
                throw new InterruptedException("Interrupted before all cache lookups could complete");
            }

            lookupCachedVulnerabilities(purlBatch, purlsToAnalyze, reportedVulnsByPurl);
        }

        reportedVulnsByPurl.putAll(analyzePurls(purlsToAnalyze));

        return assembleVdr(reportedVulnsByPurl, bomRefsByPurl);
    }

    private void lookupCachedVulnerabilities(
            List<String> purlBatch,
            Set<String> purlsToAnalyze,
            Map<String, List<GuideVulnerability>> reportedVulnsByPurl) {
        final Map<String, byte[]> cachedBytesByPurl = resultsCache.getMany(Set.copyOf(purlBatch));
        LOGGER.debug("Found cached results for {}/{} PURLs", cachedBytesByPurl.size(), purlBatch.size());

        for (final var entry : cachedBytesByPurl.entrySet()) {
            final String purl = entry.getKey();
            final byte[] cachedBytes = entry.getValue();

            purlsToAnalyze.remove(purl);

            if (cachedBytes == null) {
                continue;
            }

            try {
                final List<GuideVulnerability> vulns = objectMapper.readValue(cachedBytes, REPORTED_VULNS_TYPE);
                if (vulns != null) {
                    reportedVulnsByPurl.put(purl, vulns);
                }
            } catch (IOException e) {
                LOGGER.warn("Failed to deserialize cached component report for PURL '{}'; Will re-fetch", purl, e);
                purlsToAnalyze.add(purl);
            }
        }
    }

    private Map<String, Set<String>> collectAnalyzablePurls(Bom bom) {
        final var bomRefsByPurl = new LinkedHashMap<String, Set<String>>();

        for (final Component component : bom.getComponentsList()) {
            if (!component.hasBomRef() || !component.hasPurl()) {
                continue;
            }
            if (component.getPropertiesCount() > 0
                    && component.getPropertiesList().stream()
                            .map(Property::getName)
                            .anyMatch("dependencytrack:internal:is-internal-component"::equalsIgnoreCase)) {
                continue;
            }

            try {
                final var purl = new PackageURL(component.getPurl());
                if (!SUPPORTED_PURL_TYPES.contains(purl.getType())) {
                    LOGGER.debug(
                            "Type '{}' of PURL '{}' is not supported; Skipping", purl.getType(), component.getPurl());
                    continue;
                }
                if (purl.getVersion() == null) {
                    LOGGER.debug("PURL '{}' has no version; Skipping", component.getPurl());
                    continue;
                }

                bomRefsByPurl
                        .computeIfAbsent(purl.getCoordinates(), _ -> new HashSet<>())
                        .add(component.getBomRef());
            } catch (MalformedPackageURLException e) {
                LOGGER.warn("Failed to parse PURL '{}'; Skipping", component.getPurl(), e);
            }
        }

        return bomRefsByPurl;
    }

    private Map<String, List<GuideVulnerability>> analyzePurls(Collection<String> purls) throws InterruptedException {
        if (purls.isEmpty()) {
            return Map.of();
        }

        final var reportedVulnsByPurl = new HashMap<String, List<GuideVulnerability>>(purls.size());

        for (final var purlBatch : (Iterable<List<String>>) () -> purls.stream()
                .gather(Gatherers.windowFixed(CACHE_WRITE_BATCH_SIZE))
                .iterator()) {
            analyzePurlBatch(purlBatch, reportedVulnsByPurl);
        }

        return reportedVulnsByPurl;
    }

    private void analyzePurlBatch(List<String> purlBatch, Map<String, List<GuideVulnerability>> reportedVulnsByPurl)
            throws InterruptedException {
        final var entriesToCache = new HashMap<String, byte @Nullable []>(purlBatch.size());

        for (final String purl : purlBatch) {
            if (Thread.interrupted()) {
                throw new InterruptedException("Interrupted before all components could be analyzed");
            }

            final List<GuideVulnerability> vulns = fetchAllVulnerabilities(purl);
            if (vulns.isEmpty()) {
                entriesToCache.put(purl, null);
                continue;
            }

            reportedVulnsByPurl.put(purl, vulns);
            try {
                entriesToCache.put(purl, objectMapper.writeValueAsBytes(vulns));
            } catch (IOException e) {
                LOGGER.warn("Failed to serialize vulnerabilities for PURL '{}'; Skipping cache", purl, e);
            }
        }

        if (!entriesToCache.isEmpty()) {
            resultsCache.putMany(entriesToCache);
        }
    }

    private List<GuideVulnerability> fetchAllVulnerabilities(String purl) throws InterruptedException {
        final var allVulns = new ArrayList<GuideVulnerability>();
        long offset = 0;

        while (true) {
            if (Thread.interrupted()) {
                throw new InterruptedException("Interrupted while paginating vulnerabilities");
            }

            final GuideVulnerabilityResponse page;
            try {
                page = getVulnerabilitiesPage(purl, offset);
            } catch (IOException e) {
                RetryableVulnAnalysisException.throwIfRetryableNetworkError(e, "Sonatype Guide API request failed");
                throw new UncheckedIOException("Sonatype Guide API request failed", e);
            }

            if (page == null || page.hits() == null || page.hits().isEmpty()) {
                break;
            }

            allVulns.addAll(page.hits());
            offset += page.hits().size();
            if (offset >= page.total()) {
                break;
            }
        }

        return allVulns;
    }

    private @Nullable GuideVulnerabilityResponse getVulnerabilitiesPage(String purl, long offset)
            throws InterruptedException, IOException {
        final String encodedPurl = URLEncoder.encode(purl, StandardCharsets.UTF_8);
        final var uri = URI.create("%s/components/vulnerabilities?purl=%s&offset=%d&limit=%d"
                .formatted(apiUrl, encodedPurl, offset, PAGE_SIZE));

        final HttpRequest.Builder requestBuilder = HttpRequest.newBuilder()
                .uri(uri)
                .header("Accept", "application/json")
                .timeout(REQUEST_TIMEOUT)
                .GET();
        if (authHeaderValue != null) {
            requestBuilder.header("Authorization", authHeaderValue);
        }

        final HttpResponse<InputStream> response =
                httpClient.send(requestBuilder.build(), BodyHandlers.ofInputStream());

        try (final InputStream bodyInputStream = response.body()) {
            if (response.statusCode() == 200) {
                return objectMapper.readValue(bodyInputStream, GuideVulnerabilityResponse.class);
            }
            if (response.statusCode() == 404) {
                return null;
            }

            RetryableVulnAnalysisException.throwIfRetryableHttpError(response);
            throw new IOException("Sonatype Guide API request failed with status " + response.statusCode());
        }
    }

    private Bom assembleVdr(
            Map<String, List<GuideVulnerability>> reportedVulnsByPurl, Map<String, Set<String>> bomRefsByPurl) {
        final var vulnBuilderByVulnId = new HashMap<String, Vulnerability.Builder>();
        final var affectsByVulnId = new HashMap<String, Set<String>>();

        for (final var entry : reportedVulnsByPurl.entrySet()) {
            final String purl = entry.getKey();
            final List<GuideVulnerability> reportedVulns = entry.getValue();
            if (reportedVulns == null || reportedVulns.isEmpty()) {
                continue;
            }

            final Set<String> bomRefs = bomRefsByPurl.get(purl);
            if (bomRefs == null) {
                LOGGER.warn("""
                        Received vulnerabilities for PURL '{}', but no component \
                        with this PURL was submitted for analysis""", purl);
                continue;
            }

            addVulnerabilitiesForPurl(reportedVulns, bomRefs, vulnBuilderByVulnId, affectsByVulnId);
        }

        if (vulnBuilderByVulnId.isEmpty()) {
            return Bom.getDefaultInstance();
        }

        return Bom.newBuilder()
                .addAllVulnerabilities(vulnBuilderByVulnId.values().stream()
                        .map(Vulnerability.Builder::build)
                        .toList())
                .build();
    }

    private void addVulnerabilitiesForPurl(
            List<GuideVulnerability> reportedVulns,
            Set<String> bomRefs,
            Map<String, Vulnerability.Builder> vulnBuilderByVulnId,
            Map<String, Set<String>> affectsByVulnId) {
        for (final GuideVulnerability reportedVuln : reportedVulns) {
            if (reportedVuln == null) {
                continue;
            }
            final String vulnId = reportedVuln.vulnId();
            if (vulnId == null || vulnId.isBlank()) {
                continue;
            }

            final Vulnerability.Builder vulnBuilder = vulnBuilderByVulnId.computeIfAbsent(
                    vulnId, id -> SonatypeGuideModelConverter.convert(reportedVuln, id, aliasSyncEnabled));
            final Set<String> addedBomRefs = affectsByVulnId.computeIfAbsent(vulnId, _ -> new HashSet<>());

            for (final String bomRef : bomRefs) {
                if (addedBomRefs.add(bomRef)) {
                    vulnBuilder.addAffects(
                            VulnerabilityAffects.newBuilder().setRef(bomRef).build());
                }
            }
        }
    }
}
