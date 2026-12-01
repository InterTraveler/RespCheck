package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code rules/misconfig.yaml} 的规则测试：安全配置缺陷。
 *
 * <p>这一组的验收标准比产品规则更严：除「能命中」外，还要求
 * 「正常业务流量不能命中」，每条规则都有对应的反例用例。
 */
class MisconfigRuleTest {

    private static final String[] RULE_IDS = {
            "RC-GENERIC-SESSION-COOKIE-NO-HTTPONLY",
            "RC-GENERIC-CORS-MISCONFIG",
    };

    // ============ Cookie 安全属性 ============

    @Test
    void matchesSessionCookieWithoutHttpOnly() {
        String response = "HTTP/1.1 200 OK\r\nSet-Cookie: JSESSIONID=A1B2C3; Path=/\r\n\r\n{}";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-GENERIC-SESSION-COOKIE-NO-HTTPONLY");
        assertEquals(1, findings.size());
        assertEquals("response.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void cookieRuleIgnoresSessionCookieWithHttpOnly() {
        String response = "HTTP/1.1 200 OK\r\nSet-Cookie: JSESSIONID=A1B2C3; Path=/; HttpOnly\r\n\r\n{}";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-GENERIC-SESSION-COOKIE-NO-HTTPONLY").isEmpty(),
                "已设置 HttpOnly 的会话 Cookie 不应命中");
    }

    @Test
    void cookieRuleIgnoresNonSessionCookie() {
        String response = "HTTP/1.1 200 OK\r\nSet-Cookie: theme=dark; Path=/\r\n\r\n{}";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-GENERIC-SESSION-COOKIE-NO-HTTPONLY").isEmpty(),
                "非会话类 Cookie 不在本规则范围内");
    }

    // ============ 跨域配置 ============

    @Test
    void matchesWildcardOriginWithCredentials() {
        String response = "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\n"
                + "Access-Control-Allow-Credentials: true\r\n\r\n{}";

        ScanResult result = RespCheck.scan(null, response);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-CORS-MISCONFIG").isEmpty());
    }

    @Test
    void matchesNullOriginWithCredentials() {
        String response = "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Credentials: true\r\n"
                + "Access-Control-Allow-Origin: null\r\n\r\n{}";

        ScanResult result = RespCheck.scan(null, response);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-CORS-MISCONFIG").isEmpty());
    }

    @Test
    void corsRuleIgnoresCredentialsWithoutWildcard() {
        String response = "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: https://app.example.com\r\n"
                + "Access-Control-Allow-Credentials: true\r\n\r\n{}";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-GENERIC-CORS-MISCONFIG").isEmpty(),
                "指定可信来源的跨域配置不应命中");
    }

    @Test
    void corsRuleIgnoresWildcardWithoutCredentials() {
        String response = "HTTP/1.1 200 OK\r\nAccess-Control-Allow-Origin: *\r\n\r\n{}";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-GENERIC-CORS-MISCONFIG").isEmpty(),
                "不携带凭据的通配跨域不在本规则范围内");
    }

    /** 误报回归：普通业务流量不应命中任何配置缺陷规则。 */

    @Test
    void ordinaryTrafficTriggersNoRule() {
        ScanResult result = TestSupport.scanOrdinaryTraffic();

        TestSupport.assertNoneMatched(result, RULE_IDS);
    }

    /** 元数据。 */

    @Test
    void everyRuleCarriesProductTagAndDescription() {
        TestSupport.assertProductMetadataPresent(RULE_IDS);
    }

    @Test
    void genericRulesAreTaggedAsGeneric() {
        for (String ruleId : RULE_IDS) {
            Rule rule = TestSupport.loadRule(ruleId);
            assertNotNull(rule, "规则应能从内置规则集加载: " + ruleId);
            assertTrue(rule.getTags().contains("product:generic"), ruleId + " 应标记为通用规则");
            assertNotNull(rule.getSeverity(), "规则应有 severity: " + ruleId);
        }
    }
}
