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
import com.google.protobuf.util.JsonFormat;
import io.smallrye.config.SmallRyeConfigBuilder;
import org.cyclonedx.proto.v1_7.Bom;
import org.cyclonedx.proto.v1_7.Component;
import org.cyclonedx.proto.v1_7.Property;
import org.dependencytrack.cache.api.CacheManager;
import org.dependencytrack.cache.memory.MemoryCacheProvider;
import org.dependencytrack.plugin.config.RuntimeConfigMapper;
import org.dependencytrack.plugin.testing.ExtensionContextBuilder;
import org.dependencytrack.plugin.testing.MockConfigRegistry;
import org.dependencytrack.vulnanalysis.api.RetryableVulnAnalysisException;
import org.dependencytrack.vulnanalysis.api.VulnAnalyzer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.UncheckedIOException;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;

import static com.github.tomakehurst.wiremock.client.WireMock.aResponse;
import static com.github.tomakehurst.wiremock.client.WireMock.anyUrl;
import static com.github.tomakehurst.wiremock.client.WireMock.equalTo;
import static com.github.tomakehurst.wiremock.client.WireMock.get;
import static com.github.tomakehurst.wiremock.client.WireMock.getRequestedFor;
import static com.github.tomakehurst.wiremock.client.WireMock.stubFor;
import static com.github.tomakehurst.wiremock.client.WireMock.urlPathEqualTo;
import static com.github.tomakehurst.wiremock.client.WireMock.verify;
import static com.github.tomakehurst.wiremock.http.Fault.CONNECTION_RESET_BY_PEER;
import static net.javacrumbs.jsonunit.assertj.JsonAssertions.assertThatJson;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

@WireMockTest
class SonatypeGuideVulnAnalyzerTest {

    private CacheManager cacheManager;
    private SonatypeGuideVulnAnalyzerFactory analyzerFactory;
    private VulnAnalyzer analyzer;

    @BeforeEach
    void beforeEach(WireMockRuntimeInfo wmRuntimeInfo) {
        analyzer = createAnalyzer(wmRuntimeInfo.getHttpBaseUrl(), null, "sonatype_pat_test");
    }

    private VulnAnalyzer createAnalyzer(String apiUrl, String username, String apiToken) {
        final var cacheProvider = new MemoryCacheProvider(new SmallRyeConfigBuilder().build());
        cacheManager = cacheProvider.create();

        analyzerFactory = new SonatypeGuideVulnAnalyzerFactory();

        final var config = new SonatypeGuideVulnAnalyzerConfigV1()
                .withEnabled(true)
                .withAliasSyncEnabled(true)
                .withApiUrl(URI.create(apiUrl));
        if (username != null) {
            config.withUsername(username);
        }
        if (apiToken != null) {
            config.withApiToken(apiToken);
        }

        final var configRegistry = new MockConfigRegistry(
                Map.of(), analyzerFactory.runtimeConfigSpec(), RuntimeConfigMapper.getInstance(), config);

        analyzerFactory.init(new ExtensionContextBuilder()
                .withConfigRegistry(configRegistry)
                .withCacheManager(cacheManager)
                .build());

        return analyzerFactory.create();
    }

    @AfterEach
    void afterEach() throws Exception {
        if (analyzerFactory != null) {
            analyzerFactory.close();
        }
        if (cacheManager != null) {
            cacheManager.close();
        }
    }

    @Test
    void shouldAnalyzeAndCacheWithEmptyHits() throws Exception {
        stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                .willReturn(aResponse().withStatus(200).withBody(/* language=JSON */ """
                        {
                          "hits": [],
                          "total": 0,
                          "offset": 0,
                          "limit": 100
                        }
                        """)));

        final Bom bom = bomWithSingleComponent();

        final Bom vdr = analyzer.analyze(bom);
        assertThat(vdr).isEqualTo(Bom.getDefaultInstance());

        final Bom secondVdr = analyzer.analyze(bom);
        assertThat(secondVdr).isEqualTo(vdr);

        verify(1, getRequestedFor(anyUrl()));
    }

    @Test
    void shouldAnalyzeAndCacheWhenComponentIsNotFound() throws Exception {
        stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                .willReturn(aResponse().withStatus(404).withBody(/* language=JSON */ """
                        {
                          "success": false,
                          "message": "Component not found for PURL"
                        }
                        """)));

        final Bom bom = bomWithSingleComponent();

        final Bom vdr = analyzer.analyze(bom);
        assertThat(vdr).isEqualTo(Bom.getDefaultInstance());

        final Bom secondVdr = analyzer.analyze(bom);
        assertThat(secondVdr).isEqualTo(vdr);

        verify(1, getRequestedFor(anyUrl()));
    }

    @Test
    void shouldAnalyzeAndCacheWithVulns() throws Exception {
        stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                .withQueryParam("purl", equalTo("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1"))
                .withQueryParam("offset", equalTo("0"))
                .withQueryParam("limit", equalTo("100"))
                .willReturn(aResponse().withStatus(200).withBody(/* language=JSON */ """
                        {
                          "hits": [
                            {
                              "vulnId": "CVE-2021-44228",
                              "aliases": ["sonatype-2021-4252"],
                              "summary": "Apache Log4j2 JNDI vulnerability.",
                              "cvssSeverity": 10.0,
                              "sonatypeCvssSeverity": 10.0,
                              "cwes": ["CWE-20", "CWE-917"],
                              "kev": true,
                              "epss": 0.94358,
                              "source": "National Vulnerability Database",
                              "publishedAt": "2021-12-10T09:58:48Z"
                            },
                            {
                              "vulnId": "sonatype-2026-006746",
                              "aliases": [],
                              "summary": "Log4j - Remote Code Execution (RCE)",
                              "cvssSeverity": 0.0,
                              "sonatypeCvssSeverity": 9.2,
                              "kev": false,
                              "epss": 0.0,
                              "source": "Sonatype",
                              "publishedAt": "2026-08-26T15:19:55Z"
                            }
                          ],
                          "total": 2,
                          "offset": 0,
                          "limit": 100
                        }
                        """)));

        final var bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("log4j-core")
                        .setPurl("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1")
                        .build())
                .build();

        final Bom vdr = analyzer.analyze(bom);
        assertThatJson(JsonFormat.printer().print(vdr))
                .when(net.javacrumbs.jsonunit.core.Option.IGNORING_ARRAY_ORDER)
                .isEqualTo(/* language=JSON */ """
                        {
                          "vulnerabilities": [
                            {
                              "id": "CVE-2021-44228",
                              "source": { "name": "NVD" },
                              "references": [
                                {
                                  "id": "sonatype-2021-4252",
                                  "source": { "name": "OSSINDEX" }
                                }
                              ],
                              "ratings": [
                                {
                                  "source": { "name": "OSSINDEX" },
                                  "score": 10.0,
                                  "severity": "SEVERITY_CRITICAL",
                                  "method": "SCORE_METHOD_OTHER"
                                }
                              ],
                              "cwes": [20, 917],
                              "description": "Apache Log4j2 JNDI vulnerability.",
                              "created": "2021-12-10T09:58:48Z",
                              "published": "2021-12-10T09:58:48Z",
                              "affects": [ { "ref": "1" } ]
                            },
                            {
                              "id": "sonatype-2026-006746",
                              "source": { "name": "OSSINDEX" },
                              "ratings": [
                                {
                                  "source": { "name": "OSSINDEX" },
                                  "score": 9.2,
                                  "severity": "SEVERITY_CRITICAL",
                                  "method": "SCORE_METHOD_OTHER"
                                }
                              ],
                              "description": "Log4j - Remote Code Execution (RCE)",
                              "created": "2026-08-26T15:19:55Z",
                              "published": "2026-08-26T15:19:55Z",
                              "affects": [ { "ref": "1" } ]
                            }
                          ]
                        }
                        """);

        final var secondBom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("log4j-core")
                        .setPurl("pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1?type=jar#subpath")
                        .build())
                .build();

        final Bom secondVdr = analyzer.analyze(secondBom);
        assertThat(secondVdr).isEqualTo(vdr);

        verify(1, getRequestedFor(anyUrl()));
    }

    @Test
    void shouldPaginateVulnerabilitiesAcrossMultiplePagesAndCache() throws Exception {
        stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                .withQueryParam("offset", equalTo("0"))
                .withQueryParam("limit", equalTo("100"))
                .willReturn(aResponse().withStatus(200).withBody(/* language=JSON */ """
                        {
                          "hits": [
                            {
                              "vulnId": "CVE-2026-0001",
                              "sonatypeCvssSeverity": 7.5
                            }
                          ],
                          "total": 3,
                          "offset": 0,
                          "limit": 100
                        }
                        """)));
        stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                .withQueryParam("offset", equalTo("1"))
                .withQueryParam("limit", equalTo("100"))
                .willReturn(aResponse().withStatus(200).withBody(/* language=JSON */ """
                        {
                          "hits": [
                            {
                              "vulnId": "CVE-2026-0001",
                              "sonatypeCvssSeverity": 7.5
                            },
                            {
                              "vulnId": "CVE-2026-0002",
                              "sonatypeCvssSeverity": 5.0
                            }
                          ],
                          "total": 3,
                          "offset": 1,
                          "limit": 100
                        }
                        """)));

        final Bom vdr = analyzer.analyze(bomWithSingleComponent());
        assertThat(vdr.getVulnerabilitiesList())
                .extracting(org.cyclonedx.proto.v1_7.Vulnerability::getId)
                .containsExactlyInAnyOrder("CVE-2026-0001", "CVE-2026-0002");
        assertThat(vdr.getVulnerabilitiesList())
                .allSatisfy(vuln -> assertThat(vuln.getAffectsList()).hasSize(1));

        final Bom cachedVdr = analyzer.analyze(bomWithSingleComponent());
        assertThat(cachedVdr).isEqualTo(vdr);

        verify(2, getRequestedFor(anyUrl()));
    }

    @Test
    void shouldStopPaginationWhenPageReturnsEmptyHits() throws Exception {
        stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                .withQueryParam("offset", equalTo("0"))
                .withQueryParam("limit", equalTo("100"))
                .willReturn(aResponse().withStatus(200).withBody(/* language=JSON */ """
                        {
                          "hits": [
                            {
                              "vulnId": "CVE-2026-0001",
                              "sonatypeCvssSeverity": 7.5
                            }
                          ],
                          "total": 50,
                          "offset": 0,
                          "limit": 100
                        }
                        """)));
        stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                .withQueryParam("offset", equalTo("1"))
                .withQueryParam("limit", equalTo("100"))
                .willReturn(aResponse().withStatus(200).withBody(/* language=JSON */ """
                        {
                          "hits": [],
                          "total": 50,
                          "offset": 1,
                          "limit": 100
                        }
                        """)));

        final Bom vdr = analyzer.analyze(bomWithSingleComponent());
        assertThat(vdr.getVulnerabilitiesList())
                .extracting(org.cyclonedx.proto.v1_7.Vulnerability::getId)
                .containsExactly("CVE-2026-0001");

        verify(2, getRequestedFor(anyUrl()));
    }

    @Test
    void shouldDeduplicateComponentsSharingCoordinates() throws Exception {
        stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                .willReturn(aResponse().withStatus(200).withBody(/* language=JSON */ """
                        {
                          "hits": [
                            {
                              "vulnId": "CVE-2021-44228",
                              "sonatypeCvssSeverity": 10.0
                            }
                          ],
                          "total": 1,
                          "offset": 0,
                          "limit": 100
                        }
                        """)));

        final var bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("ref-1")
                        .setName("jackson-databind")
                        .setPurl("pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.1?type=jar")
                        .build())
                .addComponents(Component.newBuilder()
                        .setBomRef("ref-2")
                        .setName("jackson-databind")
                        .setPurl("pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.1")
                        .build())
                .build();

        final Bom vdr = analyzer.analyze(bom);
        assertThat(vdr.getVulnerabilitiesList()).hasSize(1);
        assertThat(vdr.getVulnerabilities(0).getAffectsList())
                .extracting(org.cyclonedx.proto.v1_7.VulnerabilityAffects::getRef)
                .containsExactlyInAnyOrder("ref-1", "ref-2");

        verify(1, getRequestedFor(anyUrl()));
    }

    @Test
    void shouldNotAnalyzeComponentWithoutBomRef() throws Exception {
        final var bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setName("acme-lib")
                        .setPurl("pkg:maven/com.acme/acme-lib@1.0.0")
                        .build())
                .build();

        final Bom vdr = analyzer.analyze(bom);
        assertThat(vdr).isEqualTo(Bom.getDefaultInstance());

        verify(0, getRequestedFor(anyUrl()));
    }

    @Test
    void shouldNotAnalyzeComponentWithVersionlessPurl() throws Exception {
        final var bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("acme-lib")
                        .setPurl("pkg:maven/org.acme/acme-lib")
                        .build())
                .build();

        final Bom vdr = analyzer.analyze(bom);
        assertThat(vdr).isEqualTo(Bom.getDefaultInstance());

        verify(0, getRequestedFor(anyUrl()));
    }

    @Test
    void shouldNotAnalyzeComponentWithoutPurl() throws Exception {
        final var bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("acme-lib")
                        .build())
                .build();

        final Bom vdr = analyzer.analyze(bom);
        assertThat(vdr).isEqualTo(Bom.getDefaultInstance());

        verify(0, getRequestedFor(anyUrl()));
    }

    @Test
    void shouldNotAnalyzeComponentsWithUnsupportedPurlType() throws Exception {
        final var bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("acme-artefact")
                        .setPurl("pkg:generic/acme-artefact@1.2.3")
                        .build())
                .build();

        final Bom vdr = analyzer.analyze(bom);
        assertThat(vdr).isEqualTo(Bom.getDefaultInstance());

        verify(0, getRequestedFor(anyUrl()));
    }

    @Test
    void shouldNotAnalyzeInternalComponents() throws Exception {
        final var bom = Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("acme-lib")
                        .setPurl("pkg:maven/com.acme/acme-lib@1.0.0")
                        .addProperties(Property.newBuilder()
                                .setName("dependencytrack:internal:is-internal-component")
                                .setValue("does-not-matter")
                                .build())
                        .build())
                .build();

        final Bom vdr = analyzer.analyze(bom);
        assertThat(vdr).isEqualTo(Bom.getDefaultInstance());

        verify(0, getRequestedFor(anyUrl()));
    }

    @Test
    void shouldThrowNonRetryableErrorOnPaymentRequired() {
        stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                .willReturn(aResponse().withStatus(402)));

        assertThatExceptionOfType(UncheckedIOException.class)
                .isThrownBy(() -> analyzer.analyze(bomWithSingleComponent()))
                .isNotInstanceOf(RetryableVulnAnalysisException.class);
    }

    @Test
    void shouldThrowRetryableErrorOnTooManyRequests() {
        stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                .willReturn(aResponse().withStatus(429).withHeader("Retry-After", "30")));

        assertThatExceptionOfType(RetryableVulnAnalysisException.class)
                .isThrownBy(() -> analyzer.analyze(bomWithSingleComponent()))
                .satisfies(e -> assertThat(e.retryAfter()).isEqualTo(Duration.ofSeconds(30)));
    }

    @Test
    void shouldThrowRetryableErrorOnServiceUnavailable() {
        stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                .willReturn(aResponse().withStatus(503)));

        assertThatExceptionOfType(RetryableVulnAnalysisException.class)
                .isThrownBy(() -> analyzer.analyze(bomWithSingleComponent()));
    }

    @Test
    void shouldThrowRetryableErrorOnConnectionFailure() {
        stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                .willReturn(aResponse().withFault(CONNECTION_RESET_BY_PEER)));

        assertThatExceptionOfType(RetryableVulnAnalysisException.class)
                .isThrownBy(() -> analyzer.analyze(bomWithSingleComponent()))
                .satisfies(e -> assertThat(e.retryAfter()).isNull());
    }

    @Test
    void shouldUseBasicAuthHeaderWhenUsernameIsPresent(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        analyzerFactory.close();
        cacheManager.close();
        analyzer = createAnalyzer(wmRuntimeInfo.getHttpBaseUrl(), "foo@example.com", "test-token");

        stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                .willReturn(aResponse().withStatus(404)));

        final Bom vdr = analyzer.analyze(bomWithSingleComponent());
        assertThat(vdr).isEqualTo(Bom.getDefaultInstance());

        final String expected = "Basic "
                + Base64.getEncoder().encodeToString("foo@example.com:test-token".getBytes(StandardCharsets.UTF_8));
        verify(getRequestedFor(urlPathEqualTo("/components/vulnerabilities"))
                .withHeader("Authorization", equalTo(expected)));
    }

    @Test
    void shouldSendNoAuthHeaderWhenTokenIsAbsent(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        analyzerFactory.close();
        cacheManager.close();
        analyzer = createAnalyzer(wmRuntimeInfo.getHttpBaseUrl(), null, null);

        stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                .willReturn(aResponse().withStatus(404)));

        final Bom vdr = analyzer.analyze(bomWithSingleComponent());
        assertThat(vdr).isEqualTo(Bom.getDefaultInstance());

        verify(getRequestedFor(urlPathEqualTo("/components/vulnerabilities")).withoutHeader("Authorization"));
    }

    @Test
    void shouldHandleApiUrlWithTrailingSlash(WireMockRuntimeInfo wmRuntimeInfo) throws Exception {
        analyzerFactory.close();
        cacheManager.close();
        analyzer = createAnalyzer(wmRuntimeInfo.getHttpBaseUrl() + "/", null, "sonatype_pat_test");

        stubFor(get(urlPathEqualTo("/components/vulnerabilities"))
                .willReturn(aResponse().withStatus(404)));

        final Bom vdr = analyzer.analyze(bomWithSingleComponent());
        assertThat(vdr).isEqualTo(Bom.getDefaultInstance());

        verify(getRequestedFor(urlPathEqualTo("/components/vulnerabilities"))
                .withHeader("Authorization", equalTo("Bearer sonatype_pat_test")));
    }

    private static Bom bomWithSingleComponent() {
        return Bom.newBuilder()
                .addComponents(Component.newBuilder()
                        .setBomRef("1")
                        .setName("jackson-databind")
                        .setPurl("pkg:maven/com.fasterxml.jackson.core/jackson-databind@2.13.1")
                        .build())
                .build();
    }
}
