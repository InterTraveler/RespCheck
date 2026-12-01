package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code rules/auth.yaml} 的规则测试：令牌与认证缺陷。
 *
 * <p>这一组的验收标准比产品规则更严：除「能命中」外，还要求
 * 「正常业务流量不能命中」，每条规则都有对应的反例用例。
 */
class AuthRuleTest {

    private static final String[] RULE_IDS = {
            "RC-GENERIC-JWT-ALG-NONE",
    };

    @Test
    void matchesJwtAlgNoneInHeader() {
        String request = "GET /api HTTP/1.1\r\nHost: demo.local\r\n"
                + "Authorization: Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-JWT-ALG-NONE").isEmpty());
    }

    @Test
    void matchesJwtAlgNoneInDecodedHeader() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"header\":{\"alg\":\"none\",\"typ\":\"JWT\"}}";

        ScanResult result = RespCheck.scan(null, response);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-JWT-ALG-NONE").isEmpty());
    }

    @Test
    void authRuleIgnoresSignedToken() {
        String request = "GET /api HTTP/1.1\r\nHost: demo.local\r\n"
                + "Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-GENERIC-JWT-ALG-NONE").isEmpty(),
                "正常签名的 JWT 不应命中");
    }

    /** 误报回归：普通业务流量不应命中任何认证规则。 */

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
