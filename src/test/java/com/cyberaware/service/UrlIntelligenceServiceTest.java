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

    @Test
    void lexicalMetricsShouldPopulateUrlLengthPathDepthAndQueryParamsEvenWhenProbeDisabled() {
        UrlIntelligenceService service = new UrlIntelligenceService(false);

        UrlIntelligence intel = service.inspect(
                "https://www.example.org/account/security/check?token=abc&ref=nav",
                "www.example.org"
        );

        assertThat(intel.getUrlLength()).isEqualTo(64);
        assertThat(intel.getPathDepth()).isEqualTo(3);
        assertThat(intel.getQueryParamCount()).isEqualTo(2);
        assertThat(intel.getIpv4Addresses()).isEmpty();
        assertThat(intel.getIpv6Addresses()).isEmpty();
        assertThat(intel.getNameservers()).isEmpty();
        assertThat(intel.getMxRecords()).isEmpty();
        assertThat(intel.getTlsSans()).isEmpty();
    }

    @Test
    void parseRdapJsonShouldExtractRegistrationDateAgeAndRegistrar() {
        UrlIntelligenceService service = new UrlIntelligenceService(false);
        UrlIntelligence info = new UrlIntelligence();

        String rdapPayload = """
                {
                  "ldhName": "WIKIPEDIA.ORG",
                  "events": [
                    { "eventAction": "last changed", "eventDate": "2024-01-10T00:00:00Z" },
                    { "eventAction": "registration", "eventDate": "2001-01-13T00:12:14Z" }
                  ],
                  "entities": [
                    {
                      "roles": ["registrar"],
                      "handle": "292",
                      "vcardArray": [
                        "vcard",
                        [
                          ["version", {}, "text", "4.0"],
                          ["fn", {}, "text", "MarkMonitor Inc."]
                        ]
                      ]
                    }
                  ]
                }
                """;

        service.parseRdapJson(rdapPayload, info);

        assertThat(info.getDomainCreatedDate()).isEqualTo("2001-01-13");
        assertThat(info.getDomainAgeDays()).isGreaterThan(3650L);
        assertThat(info.getRegistrarName()).isEqualTo("MarkMonitor Inc.");
        assertThat(info.getDomainAgeStatus()).contains("2001-01-13");
    }
}
