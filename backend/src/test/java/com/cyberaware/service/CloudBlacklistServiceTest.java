package com.cyberaware.service;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.method;
import static org.springframework.test.web.client.match.MockRestRequestMatchers.requestTo;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withServerError;
import static org.springframework.test.web.client.response.MockRestResponseCreators.withSuccess;

import java.util.Optional;

import com.cyberaware.dto.BlacklistCheckResult;
import com.cyberaware.model.BlacklistedUrl;
import com.cyberaware.repository.BlacklistedUrlRepository;
import org.junit.jupiter.api.Test;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.test.web.client.MockRestServiceServer;
import org.springframework.web.client.RestTemplate;

class CloudBlacklistServiceTest {

    private static final String API_URL = "https://safebrowsing.googleapis.com/v4/threatMatches:find";

    @Test
    void missingApiKeyShouldUseLocalDbVerifiedCleanly() {
        BlacklistedUrlRepository repo = mock(BlacklistedUrlRepository.class);
        CloudBlacklistService service = new CloudBlacklistService(repo, new RestTemplate(), "", API_URL);

        BlacklistCheckResult result = service.checkUrl("https://example.org/info");

        assertThat(result.isMatched()).isFalse();
        assertThat(result.getStatus()).isEqualTo(BlacklistCheckResult.STATUS_LOCAL_VERIFIED);
        assertThat(result.getDetail()).doesNotContain("not configured");
    }

    @Test
    void googleSafeBrowsingMatchShouldFlagUrl() {
        BlacklistedUrlRepository repo = mock(BlacklistedUrlRepository.class);
        RestTemplate restTemplate = new RestTemplate();
        MockRestServiceServer server = MockRestServiceServer.createServer(restTemplate);

        String responseJson = """
                {
                  "matches": [
                    {
                      "threatType": "SOCIAL_ENGINEERING",
                      "platformType": "ANY_PLATFORM",
                      "threat": { "url": "http://bad-phish.example/login" },
                      "threatEntryType": "URL"
                    }
                  ]
                }
                """;

        server.expect(requestTo(API_URL + "?key=test-api-key"))
                .andExpect(method(HttpMethod.POST))
                .andRespond(withSuccess(responseJson, MediaType.APPLICATION_JSON));

        CloudBlacklistService service = new CloudBlacklistService(repo, restTemplate, "test-api-key", API_URL);
        BlacklistCheckResult result = service.checkUrl("http://bad-phish.example/login");

        server.verify();
        assertThat(result.isMatched()).isTrue();
        assertThat(result.getStatus()).isEqualTo(BlacklistCheckResult.STATUS_FLAGGED);
        assertThat(result.getMatchedCategories()).contains("Phishing");
    }

    @Test
    void googleSafeBrowsingFailureShouldFallBackWithoutCrashing() {
        BlacklistedUrlRepository repo = mock(BlacklistedUrlRepository.class);
        RestTemplate restTemplate = new RestTemplate();
        MockRestServiceServer server = MockRestServiceServer.createServer(restTemplate);

        server.expect(requestTo(API_URL + "?key=test-api-key"))
                .andExpect(method(HttpMethod.POST))
                .andRespond(withServerError());

        CloudBlacklistService service = new CloudBlacklistService(repo, restTemplate, "test-api-key", API_URL);
        BlacklistCheckResult result = service.checkUrl("https://safe.example.com");

        server.verify();
        assertThat(result.isMatched()).isFalse();
        assertThat(result.getStatus()).isEqualTo(BlacklistCheckResult.STATUS_LOCAL_FALLBACK);
    }

    @Test
    void subdomainShouldMatchParentBlacklistedDomainInDatabase() {
        BlacklistedUrlRepository repo = mock(BlacklistedUrlRepository.class);
        when(repo.findByDomainIgnoreCase("login.secure-kyc-update-sbi.com")).thenReturn(Optional.empty());
        when(repo.findByDomainIgnoreCase("secure-kyc-update-sbi.com")).thenReturn(Optional.of(
                new BlacklistedUrl("secure-kyc-update-sbi.com", "Phishing", "Known phishing domain", "SYSTEM_SEED")
        ));

        CloudBlacklistService service = new CloudBlacklistService(repo, new RestTemplate(), "", API_URL);
        BlacklistCheckResult result = service.checkUrl("https://login.secure-kyc-update-sbi.com/auth");

        assertThat(result.isMatched()).isTrue();
        assertThat(result.getStatus()).isEqualTo(BlacklistCheckResult.STATUS_FLAGGED);
        assertThat(result.getMatchedCategories()).containsExactly("Phishing");
    }
}
