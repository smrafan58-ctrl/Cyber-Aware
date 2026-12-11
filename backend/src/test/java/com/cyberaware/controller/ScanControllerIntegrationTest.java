package com.cyberaware.controller;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.greaterThanOrEqualTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.is;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.options;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.cyberaware.repository.BlacklistedUrlRepository;
import com.cyberaware.repository.ScanHistoryRepository;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = "scanner.live-probe.enabled=false")
class ScanControllerIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private BlacklistedUrlRepository blacklistedUrlRepository;

    @Autowired
    private ScanHistoryRepository scanHistoryRepository;

    @Test
    void seededBlacklistDomainsShouldBePresentOnStartup() {
        assertThat(blacklistedUrlRepository.count()).isGreaterThanOrEqualTo(5);
    }

    @Test
    void scanEndpointShouldAnalyzeSeededPhishingUrlAndSaveHistory() throws Exception {
        long beforeCount = scanHistoryRepository.count();

        String payload = """
                {
                  "url": "http://secure-kyc-update-sbi.com/login"
                }
                """;

        mockMvc.perform(post("/api/scan")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(payload))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.riskScore", is(100)))
                .andExpect(jsonPath("$.riskLevel", is("HIGH")))
                .andExpect(jsonPath("$.securityGrade", is("F")))
                .andExpect(jsonPath("$.defangedUrl", is("hxxp://secure-kyc-update-sbi[.]com/login")))
                .andExpect(jsonPath("$.scoreBreakdown.blacklistPoints", is(80)))
                .andExpect(jsonPath("$.threatCategory", is("Phishing")))
                .andExpect(jsonPath("$.blacklistStatus", is("FLAGGED")))
                .andExpect(jsonPath("$.domain", is("secure-kyc-update-sbi.com")))
                .andExpect(jsonPath("$.https", is(false)))
                .andExpect(jsonPath("$.hyphenCount", is(3)))
                .andExpect(jsonPath("$.ruleHits", hasSize(greaterThanOrEqualTo(3))))
                .andExpect(jsonPath("$.intelligence.anatomy.domain", is("secure-kyc-update-sbi.com")))
                .andExpect(jsonPath("$.intelligence.urlLength", is(38)))
                .andExpect(jsonPath("$.intelligence.pathDepth", is(1)))
                .andExpect(jsonPath("$.intelligence.queryParamCount", is(0)))
                .andExpect(jsonPath("$.scanId").isNumber());

        assertThat(scanHistoryRepository.count()).isEqualTo(beforeCount + 1);

        mockMvc.perform(get("/api/recent-urls"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$[0].domain", is("secure-kyc-update-sbi.com")));

        mockMvc.perform(get("/api/stats"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.totalScans", greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.highRiskScans", greaterThanOrEqualTo(1)))
                .andExpect(jsonPath("$.blacklistedDomains", greaterThanOrEqualTo(5)));
    }

    @Test
    void nonUrlTextAndBlankInputShouldReturn400BadRequest() throws Exception {
        mockMvc.perform(post("/api/scan")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\": \"   \"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").isNotEmpty());

        mockMvc.perform(post("/api/scan")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"url\": \"Please stay on Skype video call for verification\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").isNotEmpty());
    }

    @Test
    void healthAndCorsPreflightShouldSucceed() throws Exception {
        mockMvc.perform(get("/api/health"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.status", is("UP")))
                .andExpect(jsonPath("$.service", is("cyberaware-backend")));

        mockMvc.perform(options("/api/scan")
                        .header("Origin", "http://localhost:3000")
                        .header("Access-Control-Request-Method", "POST")
                        .header("Access-Control-Request-Headers", "Content-Type"))
                .andExpect(status().isOk())
                .andExpect(header().string("Access-Control-Allow-Origin", "http://localhost:3000"));
    }
}
