package com.cyberaware.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.util.List;

import com.cyberaware.dto.BlacklistCheckResult;
import com.cyberaware.dto.ScanResult;
import com.cyberaware.dto.UrlIntelligence;
import com.cyberaware.repository.BlacklistedUrlRepository;
import com.cyberaware.repository.ScanHistoryRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.web.client.RestTemplate;

class RiskAnalysisServiceTest {

    private CloudBlacklistService cloudBlacklistService;
    private ScanHistoryRepository scanHistoryRepository;
    private RiskAnalysisService riskAnalysisService;

    @BeforeEach
    void setUp() {
        BlacklistedUrlRepository blacklistedUrlRepository = mock(BlacklistedUrlRepository.class);
        cloudBlacklistService = new CloudBlacklistService(
                blacklistedUrlRepository,
                new RestTemplate(),
                "",
                "https://safebrowsing.googleapis.com/v4/threatMatches:find"
        );
        scanHistoryRepository = mock(ScanHistoryRepository.class);
        riskAnalysisService = new RiskAnalysisService(cloudBlacklistService, scanHistoryRepository);
    }

    @Test
    void safeOfficialUrlShouldScoreZeroAndSafe() {
        ScanResult result = riskAnalysisService.analyzeUrl("https://www.wikipedia.org");

        assertThat(result.getRiskScore()).isEqualTo(0);
        assertThat(result.getRiskLevel()).isEqualTo("LOW");
        assertThat(result.getSecurityGrade()).isEqualTo("A");
        assertThat(result.getDefangedUrl()).isEqualTo("hxxps://www.wikipedia[.]org");
        assertThat(result.getThreatCategory()).isEqualTo("Safe");
        assertThat(result.getDomain()).isEqualTo("wikipedia.org");
        assertThat(result.isHttps()).isTrue();
        assertThat(result.getScheme()).isEqualTo("https");
        assertThat(result.getReasons()).isEmpty();
        assertThat(result.getRuleHits()).isEmpty();
    }

    @Test
    void officialBankingDomainShouldNotTriggerLookalikePenalty() {
        ScanResult result = riskAnalysisService.analyzeUrl("https://www.sbi.co.in/web/personal-banking");

        assertThat(result.getRiskScore()).isEqualTo(0);
        assertThat(result.getRiskLevel()).isEqualTo("LOW");
        assertThat(result.getThreatCategory()).isEqualTo("Safe");
    }

    @Test
    void messageTextAndNonHttpSchemesShouldBeRejected() {
        assertThatThrownBy(() -> riskAnalysisService.analyzeUrl("Urgent CBI digital arrest stay on video call"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("single valid URL");

        assertThatThrownBy(() -> riskAnalysisService.analyzeUrl("javascript:alert(1)"))
                .isInstanceOf(IllegalArgumentException.class);

        assertThatThrownBy(() -> riskAnalysisService.analyzeUrl("not-a-domain"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void rawIpAndApkPayloadUrlShouldDetectMalwareHighRisk() {
        ScanResult result = riskAnalysisService.analyzeUrl("http://192.168.1.45/downloads/update-app.apk");

        // +40 (.apk), +35 (raw IP), +15 (http + update/apk) = 90
        assertThat(result.getRiskScore()).isEqualTo(90);
        assertThat(result.getRiskLevel()).isEqualTo("HIGH");
        assertThat(result.getThreatCategory()).isEqualTo("Malware");
        assertThat(result.isHttps()).isFalse();
        assertThat(result.getReasons()).hasSize(3);
        assertThat(result.getRuleHits()).hasSize(3);
    }

    @Test
    void deceptiveLookalikePhishingUrlShouldScoreHigh() {
        ScanResult result = riskAnalysisService.analyzeUrl(
                "http://sbi.co.in@sbi-kyc-verify-alert.xyz/login");

        // +30 (lookalike), +25 (@ + hyphens), +15 (.xyz), +15 (http + login/kyc/verify) = 85
        assertThat(result.getRiskScore()).isEqualTo(85);
        assertThat(result.getRiskLevel()).isEqualTo("HIGH");
        assertThat(result.getThreatCategory()).isEqualTo("Phishing");
    }

    @Test
    void urlShortenerShouldTriggerObfuscationWarning() {
        ScanResult result = riskAnalysisService.analyzeUrl("https://bit.ly/3xyzDemo");

        assertThat(result.getRiskScore()).isEqualTo(20);
        assertThat(result.getRiskLevel()).isEqualTo("LOW");
        assertThat(result.getReasons()).hasSize(1);
    }

    @Test
    void openRedirectQueryAndDgaDomainShouldTriggerTelemetryRules() {
        ScanResult redirectResult = riskAnalysisService.analyzeUrl(
                "https://example.org/auth?redirect=https://evil.example/login");
        assertThat(redirectResult.getRiskScore()).isEqualTo(15);
        assertThat(redirectResult.getRuleHits()).extracting(ScanResult.RuleHit::rule)
                .contains("Query Obfuscation");

        ScanResult dgaResult = riskAnalysisService.analyzeUrl("https://xk92mzp4q7w1ab8c.com/login");
        assertThat(dgaResult.getRiskScore()).isEqualTo(15);
        assertThat(dgaResult.getIntelligence().getDomainEntropy()).isGreaterThanOrEqualTo(3.85);
        assertThat(dgaResult.getRuleHits()).extracting(ScanResult.RuleHit::rule)
                .contains("Algorithmic Domain Entropy");
    }

    @Test
    void defangAndScoreBreakdownShouldPopulateAccurately() {
        ScanResult result = riskAnalysisService.analyzeUrl("http://192.168.1.45/downloads/update-app.apk");

        assertThat(result.getDefangedUrl()).isEqualTo("hxxp://192[.]168[.]1[.]45/downloads/update-app.apk");
        assertThat(result.getSecurityGrade()).isEqualTo("F");
        assertThat(result.getScoreBreakdown()).isNotNull();
        assertThat(result.getScoreBreakdown().blacklistPoints()).isEqualTo(0);
        assertThat(result.getScoreBreakdown().infrastructurePoints()).isEqualTo(15);
        assertThat(result.getScoreBreakdown().heuristicPoints()).isEqualTo(75);
    }

    @Test
    void cloudBlacklistMatchShouldAdd80PointsAndFlagUrl() {
        CloudBlacklistService mockBlacklist = mock(CloudBlacklistService.class);
        when(mockBlacklist.normalizeDomain("https://evil-phish.com/verify")).thenReturn("evil-phish.com");
        when(mockBlacklist.checkUrl("https://evil-phish.com/verify")).thenReturn(new BlacklistCheckResult(
                true,
                BlacklistCheckResult.STATUS_FLAGGED,
                "Matched in Google Safe Browsing",
                List.of("Cloud Blacklist Match (+80): Google Safe Browsing flagged 'https://evil-phish.com/verify' as SOCIAL_ENGINEERING."),
                List.of("Phishing")
        ));

        RiskAnalysisService serviceWithMock = new RiskAnalysisService(mockBlacklist, scanHistoryRepository);
        ScanResult result = serviceWithMock.analyzeUrl("https://evil-phish.com/verify");

        assertThat(result.getRiskScore()).isEqualTo(80);
        assertThat(result.getRiskLevel()).isEqualTo("HIGH");
        assertThat(result.getThreatCategory()).isEqualTo("Phishing");
        assertThat(result.getBlacklistStatus()).isEqualTo("FLAGGED");
    }

    @Test
    void typosquattedBrandDomainShouldTriggerPhishingFinding() {
        ScanResult result = riskAnalysisService.analyzeUrl("https://wikiped1a.org/login");

        assertThat(result.getRiskScore()).isGreaterThanOrEqualTo(30);
        assertThat(result.getRuleHits()).extracting(ScanResult.RuleHit::rule)
                .contains("Typosquatted Domain");
    }

    @Test
    void newlyRegisteredDomainAndWeakTlsShouldTriggerInfrastructureFindings() {
        UrlIntelligenceService mockIntel = mock(UrlIntelligenceService.class);
        UrlIntelligence info = new UrlIntelligence();
        info.setAnatomy(new UrlIntelligence.UrlAnatomy("https", "", "", "freshphish.example", "", "/", ""));
        info.setDomainEntropy(3.2);
        info.setDomainAgeDays(4L);
        info.setTlsChecked(true);
        info.setTlsValid(true);
        info.setTlsProtocol("TLSv1.1");
        when(mockIntel.inspect("https://freshphish.example", "freshphish.example")).thenReturn(info);

        RiskAnalysisService service = new RiskAnalysisService(cloudBlacklistService, scanHistoryRepository, mockIntel);
        ScanResult result = service.analyzeUrl("https://freshphish.example");

        // +20 (Newly Registered Domain) + +15 (Legacy TLS Protocol) = 35
        assertThat(result.getRiskScore()).isEqualTo(35);
        assertThat(result.getRiskLevel()).isEqualTo("MEDIUM");
        assertThat(result.getRuleHits()).extracting(ScanResult.RuleHit::rule)
                .contains("Newly Registered Domain", "Legacy TLS Protocol");
    }
}
