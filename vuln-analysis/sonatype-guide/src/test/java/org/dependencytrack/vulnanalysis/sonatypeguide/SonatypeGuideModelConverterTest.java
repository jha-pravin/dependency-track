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

import org.cyclonedx.proto.v1_7.ScoreMethod;
import org.cyclonedx.proto.v1_7.Severity;
import org.cyclonedx.proto.v1_7.Vulnerability;
import org.cyclonedx.proto.v1_7.VulnerabilityReference;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.groups.Tuple.tuple;

class SonatypeGuideModelConverterTest {

    @ParameterizedTest
    @CsvSource({
        "CVE-2021-44228, NVD",
        "cve-2021-44228, NVD",
        "GHSA-jfh8-c2jp-5v3q, GITHUB",
        "sonatype-2026-006746, OSSINDEX",
        "CUSTOM-123, OSSINDEX"
    })
    void shouldResolvePrimarySource(String vulnId, String expectedSource) {
        final var reported = new GuideVulnerability(vulnId, null, null, null, null, null, null, null, null, null);

        final Vulnerability converted =
                SonatypeGuideModelConverter.convert(reported, vulnId, true).build();

        assertThat(converted.getId()).isEqualTo(vulnId);
        assertThat(converted.getSource().getName()).isEqualTo(expectedSource);
    }

    @ParameterizedTest
    @CsvSource({
        "10.0, 0.0, 10.0, SEVERITY_CRITICAL",
        "9.0, 5.0, 9.0, SEVERITY_CRITICAL",
        "8.9, 0.0, 8.9, SEVERITY_HIGH",
        "7.0, 0.0, 7.0, SEVERITY_HIGH",
        "6.9, 0.0, 6.9, SEVERITY_MEDIUM",
        "4.0, 0.0, 4.0, SEVERITY_MEDIUM",
        "3.9, 0.0, 3.9, SEVERITY_LOW",
        "0.1, 0.0, 0.1, SEVERITY_LOW",
        "0.0, 7.5, 7.5, SEVERITY_HIGH"
    })
    void shouldConvertRatingsWithDerivedSeverity(
            double sonatypeScore, double baseScore, double expectedScore, Severity expectedSeverity) {
        final var reported = new GuideVulnerability(
                "sonatype-2026-006746", null, null, baseScore, sonatypeScore, null, null, null, null, null);

        final Vulnerability converted = SonatypeGuideModelConverter.convert(reported, "sonatype-2026-006746", true)
                .build();

        assertThat(converted.getRatingsList()).satisfiesExactly(rating -> {
            assertThat(rating.getSource().getName()).isEqualTo("OSSINDEX");
            assertThat(rating.getMethod()).isEqualTo(ScoreMethod.SCORE_METHOD_OTHER);
            assertThat(rating.getScore()).isEqualTo(expectedScore);
            assertThat(rating.getSeverity()).isEqualTo(expectedSeverity);
        });
    }

    @Test
    void shouldOmitRatingWhenScoresAreZeroOrNull() {
        final var reported =
                new GuideVulnerability("CVE-2026-101356", null, null, 0.0, null, null, null, null, null, null);

        final Vulnerability converted = SonatypeGuideModelConverter.convert(reported, "CVE-2026-101356", true)
                .build();

        assertThat(converted.getRatingsList()).isEmpty();
    }

    @Test
    void shouldConvertAliasesOnlyWhenEnabledAndKnownAndDeduplicate() {
        final var reported = new GuideVulnerability(
                "CVE-2021-45046",
                List.of(
                        "CVE-2021-45046",
                        "sonatype-2021-4560",
                        "SONATYPE-2021-4560",
                        "GHSA-7rjr-3q55-vv33",
                        "OTHER-999"),
                null,
                null,
                null,
                null,
                null,
                null,
                null,
                null);

        final Vulnerability withAliases = SonatypeGuideModelConverter.convert(reported, "CVE-2021-45046", true)
                .build();
        assertThat(withAliases.getReferencesList())
                .extracting(
                        VulnerabilityReference::getId, ref -> ref.getSource().getName())
                .containsExactly(tuple("sonatype-2021-4560", "OSSINDEX"), tuple("GHSA-7rjr-3q55-vv33", "GITHUB"));

        final Vulnerability withoutAliases = SonatypeGuideModelConverter.convert(reported, "CVE-2021-45046", false)
                .build();
        assertThat(withoutAliases.getReferencesList()).isEmpty();
    }

    @Test
    void shouldParseCwesAndIgnoreInvalidEntries() {
        final var reported = new GuideVulnerability(
                "CVE-2021-44228",
                null,
                null,
                null,
                null,
                List.of("CWE-20", "cwe-400", "502", "not-a-cwe", "CWE-99999999999999"),
                null,
                null,
                null,
                null);

        final Vulnerability converted = SonatypeGuideModelConverter.convert(reported, "CVE-2021-44228", true)
                .build();

        assertThat(converted.getCwesList()).containsExactly(20, 400, 502);
    }

    @Test
    void shouldIgnoreMalformedPublishedAtTimestamp() {
        final var reported = new GuideVulnerability(
                "CVE-2021-44228", null, null, null, null, null, null, null, null, "not-a-timestamp");

        final Vulnerability converted = SonatypeGuideModelConverter.convert(reported, "CVE-2021-44228", true)
                .build();

        assertThat(converted.hasCreated()).isFalse();
        assertThat(converted.hasPublished()).isFalse();
    }
}
