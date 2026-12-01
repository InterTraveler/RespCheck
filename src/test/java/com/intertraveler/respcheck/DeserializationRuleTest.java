package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code rules/deserialization.yaml} 的规则测试：不安全反序列化。
 *
 * <p>这一组的验收标准比产品规则更严：除「能命中」外，还要求
 * 「正常业务流量不能命中」，每条规则都有对应的反例用例。
 */
class DeserializationRuleTest {

    private static final String[] RULE_IDS = {
            "RC-GENERIC-JAVA-DESERIALIZATION",
    };

    @Test
    void matchesCommonsCollectionsGadget() {
        String request = "POST /api HTTP/1.1\r\nHost: demo.local\r\n\r\n"
                + "{\"obj\":\"org.apache.commons.collections.functors.InvokerTransformer\"}";

        ScanResult result = RespCheck.scan(request, null);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-JAVA-DESERIALIZATION").isEmpty());
    }

    @Test
    void matchesBeanUtilsGadget() {
        String request = "POST /api HTTP/1.1\r\nHost: demo.local\r\n\r\n"
                + "{\"obj\":\"org.apache.commons.beanutils.BeanComparator\"}";

        ScanResult result = RespCheck.scan(request, null);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-JAVA-DESERIALIZATION").isEmpty());
    }

    @Test
    void matchesSerializedStreamMagicNumber() {
        String request = "POST /api HTTP/1.1\r\nContent-Type: application/octet-stream\r\n\r\n"
                + "aced0005 73720011 6d6172697468656464";

        ScanResult result = RespCheck.scan(request, null);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-JAVA-DESERIALIZATION").isEmpty());
    }

    @Test
    void matchesByteSpacedSerializedStreamMagicNumber() {
        String request = "POST /api HTTP/1.1\r\nContent-Type: application/octet-stream\r\n\r\n"
                + "ac ed 00 05 73 72 00 11 6d 61 72 69 74 68 65 64 64";

        ScanResult result = RespCheck.scan(request, null);

        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-JAVA-DESERIALIZATION").isEmpty());
    }

    @Test
    void javaDeserializationRuleIgnoresHexLikeBusinessValue() {
        String request = "POST /api HTTP/1.1\r\nHost: demo.local\r\n\r\n"
                + "{\"order\":\"aced000500000000\"}";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-GENERIC-JAVA-DESERIALIZATION").isEmpty(),
                "普通十六进制串不应命中序列化流魔数");
    }

    /** 误报回归：普通业务流量不应命中任何反序列化规则。 */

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
