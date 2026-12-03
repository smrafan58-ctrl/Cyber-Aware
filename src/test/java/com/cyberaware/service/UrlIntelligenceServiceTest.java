package com.cyberaware.service;

import static org.assertj.core.api.Assertions.assertThat;

import com.cyberaware.dto.UrlIntelligence;
import org.junit.jupiter.api.Test;

class UrlIntelligenceServiceTest {

    @Test
    void parseAnatomyShouldDecomposeSubdomainUserinfoPortPathAndQuery() {
        UrlIntelligenceService service = new UrlIntelligenceService(false);

        UrlIntelligence.UrlAnatomy anatomy = service.parseAnatomy(
                "https://sbi.co.in@login.evil-phish.co.in:8443/verify?next=http://bad.com",
                "login.evil-phish.co.in"
        );

        assertThat(anatomy.scheme()).isEqualTo("https");
        assertThat(anatomy.userInfo()).isEqualTo("sbi.co.in");
        assertThat(anatomy.subdomain()).isEqualTo("login");
        assertThat(anatomy.domain()).isEqualTo("evil-phish.co.in");
        assertThat(anatomy.port()).isEqualTo("8443");
        assertThat(anatomy.path()).isEqualTo("/verify");
        assertThat(anatomy.query()).isEqualTo("next=http://bad.com");
    }

    @Test
    void ssrfGuardShouldBlockLoopbackAndPrivateIpsEvenWhenLiveProbeEnabled() {
        UrlIntelligenceService service = new UrlIntelligenceService(true);

        UrlIntelligence loopback = service.inspect("http://127.0.0.1/admin", "127.0.0.1");
        assertThat(loopback.isDnsResolved()).isFalse();
        assertThat(loopback.getDnsStatus()).contains("SSRF protection");

        UrlIntelligence privateIp = service.inspect("http://192.168.1.45/app.apk", "192.168.1.45");
        assertThat(privateIp.isDnsResolved()).isFalse();
        assertThat(privateIp.getDnsStatus()).contains("SSRF protection");
    }

    @Test
    void entropyShouldDistinguishNormalDomainsFromAlgorithmicStrings() {
        UrlIntelligenceService service = new UrlIntelligenceService(false);

        double normal = service.computeShannonEntropy("wikipedia.org");
        double randomDga = service.computeShannonEntropy("xk92mzp4q7w1ab8c.com");

        assertThat(randomDga).isGreaterThan(normal);
        assertThat(randomDga).isGreaterThan(3.85);
    }
}
