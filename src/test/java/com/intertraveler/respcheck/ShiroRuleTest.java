package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code rules/shiro.yaml} 的规则测试：只针对 RC-JVM-SHIRO-REMEMBERME 这一条规则。
 *
 * <p>引擎自身的行为（去重、排序、截断等）在 {@link RespCheckTest} 里验证。
 */
class ShiroRuleTest {

    private static final String RULE_ID = "RC-JVM-SHIRO-REMEMBERME";

    /** 命中范围。 */

    @Test
    void matchesRememberMeCookieInResponseHeaders() {
        String response = "HTTP/1.1 200 OK\r\nSet-Cookie: rememberMe=deleteMe; Path=/; HttpOnly\r\n\r\n";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, RULE_ID);
        assertEquals(1, findings.size());
        assertEquals("response.headers", findings.get(0).getTargets().get(0));
        assertTrue(findings.get(0).getMatch().contains("rememberMe=deleteMe"));
    }

    @Test
    void matchesRememberMeWithoutOtherCookieAttributes() {
        String response = "HTTP/1.1 200 OK\r\nSet-Cookie: rememberMe=deleteMe\r\n\r\n";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, RULE_ID).size());
    }

    @Test
    void matchesCaseInsensitively() {
        String response = "HTTP/1.1 200 OK\r\nSet-Cookie: REMEMBERME=DELETEME; Path=/\r\n\r\n";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, RULE_ID).size());
    }

    @Test
    void doesNotMatchInRequestHeaders() {
        String request = "GET /x HTTP/1.1\r\nCookie: rememberMe=deleteMe\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, RULE_ID).isEmpty(),
                "rule is restricted to response.headers");
    }

    @Test
    void doesNotMatchInRequestBody() {
        String request = "POST /x HTTP/1.1\r\n\r\nrememberMe=deleteMe";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, RULE_ID).isEmpty());
    }

    @Test
    void doesNotMatchInResponseBody() {
        String response = "HTTP/1.1 200 OK\r\n\r\n{\"data\":\"rememberMe=deleteMe\"}";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, RULE_ID).isEmpty(),
                "rule is restricted to response.headers");
    }

    @Test
    void doesNotMatchOtherCookieValues() {
        String response = "HTTP/1.1 200 OK\r\nSet-Cookie: JSESSIONID=ABC123; Path=/\r\n\r\n";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, RULE_ID).isEmpty());
    }

    /** 排除逻辑。 */

    @Test
    void hasNoExcludesSoBlockedMarkersDoNotSuppressIt() {
        String response = "HTTP/1.1 403 OK\r\nSet-Cookie: rememberMe=deleteMe\r\n\r\nwaf blocked";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, RULE_ID).size(),
                "shiro rule declares no excludes, so nothing suppresses it");
    }

    /** 默认密钥。 */

    @Test
    void matchesDefaultRememberMeKey() {
        String request = "POST /login HTTP/1.1\r\nHost: demo.local\r\n\r\n"
                + "rememberMe=kPH+bIxk5D2deZiIxcaaaA==";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-JVM-SHIRO-DEFAULT-KEY");
        assertEquals(1, findings.size());
        assertEquals("request.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void doesNotMatchRandomBase64() {
        String request = "POST /login HTTP/1.1\r\n\r\nrememberMe=aGVsbG8gd29ybGQ=";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-JVM-SHIRO-DEFAULT-KEY").isEmpty());
    }

    /** rememberMe 密文。 */

    @Test
    void matchesRememberMeCipherText() {
        String response = "HTTP/1.1 200 OK\r\n"
                + "Set-Cookie: rememberMe=rO0ABXNyABFqYXZhLmFwaQ==; Path=/\r\n\r\n";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-JVM-SHIRO-REMEMBERME-SERIALIZED");
        assertEquals(1, findings.size());
        assertEquals("response.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void doesNotMatchDeleteMeMarkerAsCipherText() {
        String response = "HTTP/1.1 200 OK\r\nSet-Cookie: rememberMe=deleteMe; Path=/\r\n\r\n";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-JVM-SHIRO-REMEMBERME-SERIALIZED").isEmpty(),
                "deleteMe 是占位符，不是密文");
    }

    /** 元数据。 */

    @Test
    void carriesCveAndCweTags() {
        ScanResult result = RespCheck.scan(null, "HTTP/1.1 200 OK\r\nSet-Cookie: rememberMe=deleteMe\r\n\r\n");

        Finding finding = TestSupport.findingsOf(result, RULE_ID).get(0);

        assertTrue(finding.getTags().contains("cve:CVE-2016-4437"), finding.getTags().toString());
        assertTrue(finding.getTags().contains("cwe:CWE-502"), finding.getTags().toString());
    }

    @Test
    void descriptionIsPassedThrough() {
        ScanResult result = RespCheck.scan(null, "HTTP/1.1 200 OK\r\nSet-Cookie: rememberMe=deleteMe\r\n\r\n");

        String description = TestSupport.findingsOf(result, RULE_ID).get(0).getDescription();

        assertNotNull(description);
        assertTrue(description.contains("rememberMe=deleteMe"), description);
    }

    @Test
    void ruleDefinitionMatchesYaml() {
        Rule rule = TestSupport.loadRule(RULE_ID);

        assertNotNull(rule, "rule should be loaded from shiro.yaml");
        assertEquals(Rule.Severity.HIGH, rule.getSeverity());
        assertEquals("fingerprint", rule.getCategory());
        assertEquals(1, rule.getPatterns().size());
        assertTrue(rule.getExcludes().isEmpty());
        assertEquals(1, rule.getTargets().size());
        assertTrue(rule.getTargets().contains("response.headers"));
        assertFalse(rule.getDescription().isEmpty());
        assertNotNull(rule.getTags());
    }

    public static void main(String[] args) {
    }
}
