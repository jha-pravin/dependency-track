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

import com.google.protobuf.Timestamp;
import org.cyclonedx.proto.v1_7.ScoreMethod;
import org.cyclonedx.proto.v1_7.Severity;
import org.cyclonedx.proto.v1_7.Source;
import org.cyclonedx.proto.v1_7.Vulnerability;
import org.cyclonedx.proto.v1_7.VulnerabilityRating;
import org.cyclonedx.proto.v1_7.VulnerabilityReference;
import org.jspecify.annotations.Nullable;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class SonatypeGuideModelConverter {

    private static final Logger LOGGER = LoggerFactory.getLogger(SonatypeGuideModelConverter.class);
    private static final Pattern CWE_PATTERN = Pattern.compile("(cwe-)?(\\d+)", Pattern.CASE_INSENSITIVE);
    private static final Source SOURCE_NVD = Source.newBuilder().setName("NVD").build();
    private static final Source SOURCE_GITHUB =
            Source.newBuilder().setName("GITHUB").build();
    private static final Source SOURCE_OSSINDEX =
            Source.newBuilder().setName("OSSINDEX").build();

    private SonatypeGuideModelConverter() {}

    static Vulnerability.Builder convert(GuideVulnerability reportedVuln, String vulnId, boolean includeAliases) {
        final var vulnBuilder = Vulnerability.newBuilder().setId(vulnId);

        vulnBuilder.setSource(resolvePrimarySource(vulnId));

        if (includeAliases && reportedVuln.aliases() != null) {
            addAliases(vulnBuilder, reportedVuln.aliases(), vulnId);
        }

        if (reportedVuln.summary() != null && !reportedVuln.summary().isBlank()) {
            vulnBuilder.setDescription(reportedVuln.summary());
        }

        if (reportedVuln.cwes() != null) {
            addCwes(vulnBuilder, reportedVuln.cwes());
        }

        if (reportedVuln.publishedAt() != null && !reportedVuln.publishedAt().isBlank()) {
            final Timestamp published = convertTimestamp(reportedVuln.publishedAt());
            if (published != null) {
                vulnBuilder.setCreated(published);
                vulnBuilder.setPublished(published);
            }
        }

        final VulnerabilityRating rating = convertRating(reportedVuln);
        if (rating != null) {
            vulnBuilder.addRatings(rating);
        }

        return vulnBuilder;
    }

    private static void addAliases(Vulnerability.Builder vulnBuilder, List<String> aliases, String vulnId) {
        final var seenAliases = new HashSet<String>();
        for (final String alias : aliases) {
            if (alias == null || alias.isBlank() || alias.equalsIgnoreCase(vulnId)) {
                continue;
            }
            if (!seenAliases.add(alias.toLowerCase(Locale.ROOT))) {
                continue;
            }
            final Source aliasSource = resolveKnownAliasSource(alias);
            if (aliasSource == null) {
                continue;
            }
            vulnBuilder.addReferences(VulnerabilityReference.newBuilder()
                    .setId(alias)
                    .setSource(aliasSource)
                    .build());
        }
    }

    private static void addCwes(Vulnerability.Builder vulnBuilder, List<String> cwes) {
        for (final String cwe : cwes) {
            if (cwe == null) {
                continue;
            }
            final Matcher matcher = CWE_PATTERN.matcher(cwe);
            if (!matcher.matches()) {
                continue;
            }
            try {
                vulnBuilder.addCwes(Integer.parseInt(matcher.group(2)));
            } catch (NumberFormatException e) {
                LOGGER.warn("Failed to parse CWE '{}'; Ignoring", cwe, e);
            }
        }
    }

    private static Source resolvePrimarySource(String vulnId) {
        final Source knownSource = resolveKnownAliasSource(vulnId);
        return knownSource != null ? knownSource : SOURCE_OSSINDEX;
    }

    private static @Nullable Source resolveKnownAliasSource(String vulnId) {
        final String lowerId = vulnId.toLowerCase(Locale.ROOT);
        if (lowerId.startsWith("cve-")) {
            return SOURCE_NVD;
        }
        if (lowerId.startsWith("ghsa-")) {
            return SOURCE_GITHUB;
        }
        if (lowerId.startsWith("sonatype-")) {
            return SOURCE_OSSINDEX;
        }
        return null;
    }

    private static @Nullable VulnerabilityRating convertRating(GuideVulnerability reportedVuln) {
        final Double sonatypeScore = reportedVuln.sonatypeCvssSeverity();
        final Double baseScore = reportedVuln.cvssSeverity();

        final double score;
        if (sonatypeScore != null && sonatypeScore > 0.0) {
            score = sonatypeScore;
        } else if (baseScore != null && baseScore > 0.0) {
            score = baseScore;
        } else {
            return null;
        }

        return VulnerabilityRating.newBuilder()
                .setSource(SOURCE_OSSINDEX)
                .setMethod(ScoreMethod.SCORE_METHOD_OTHER)
                .setScore(score)
                .setSeverity(mapSeverity(score))
                .build();
    }

    private static Severity mapSeverity(double score) {
        if (score >= 9.0) {
            return Severity.SEVERITY_CRITICAL;
        }
        if (score >= 7.0) {
            return Severity.SEVERITY_HIGH;
        }
        if (score >= 4.0) {
            return Severity.SEVERITY_MEDIUM;
        }
        if (score > 0.0) {
            return Severity.SEVERITY_LOW;
        }
        return Severity.SEVERITY_UNKNOWN;
    }

    private static @Nullable Timestamp convertTimestamp(String isoTimestamp) {
        try {
            final Instant instant = Instant.parse(isoTimestamp);
            return Timestamp.newBuilder()
                    .setSeconds(instant.getEpochSecond())
                    .setNanos(instant.getNano())
                    .build();
        } catch (DateTimeParseException e) {
            LOGGER.warn("Failed to parse publishedAt timestamp '{}'; Ignoring", isoTimestamp, e);
            return null;
        }
    }
}
