package com.intertraveler.respcheck;

import java.util.ArrayList;
import java.util.List;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 测试公用工具：按规则 id 过滤命中、从内置规则集取规则定义、误报回归素材。
 */
final class TestSupport {

    /** 一份普通业务流量（下单接口），用作各规则文件的误报回归素材。 */
    static final String ORDINARY_REQUEST =
            "POST /api/v1/orders HTTP/1.1\r\n"
            + "Host: shop.example.com\r\n"
            + "User-Agent: Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7)\r\n"
            + "Accept: application/json\r\n"
            + "Content-Type: application/json\r\n\r\n"
            + "{\"sku\":\"A-1002\",\"qty\":3,\"note\":\"ship fast\"}";

    static final String ORDINARY_RESPONSE =
            "HTTP/1.1 200 OK\r\n"
            + "Server: nginx/1.24.0\r\n"
            + "Content-Type: application/json\r\n\r\n"
            + "{\"code\":0,\"msg\":\"ok\",\"data\":{\"id\":88123,\"total\":59.9}}";

    private TestSupport() {
    }

    /** 只挑出指定规则的命中，避免其它内置规则干扰计数。 */
    static List<Finding> findingsOf(ScanResult result, String ruleId) {
        List<Finding> matched = new ArrayList<Finding>();
        for (Finding finding : result.getFindings()) {
            if (ruleId.equals(finding.getId())) {
                matched.add(finding);
            }
        }
        return matched;
    }

    /** 从内置规则集中按 id 取规则定义。 */
    static Rule loadRule(String ruleId) {
        List<ScanResult.ScanError> errors = new ArrayList<ScanResult.ScanError>();
        for (RuleLoader.CompiledRule compiled : RuleLoader.load(null, errors)) {
            if (compiled.rule.getId().equals(ruleId)) {
                return compiled.rule;
            }
        }
        return null;
    }

    /** 用普通业务流量扫描一次，供误报回归断言复用。 */
    static ScanResult scanOrdinaryTraffic() {
        return RespCheck.scan(ORDINARY_REQUEST, ORDINARY_RESPONSE);
    }

    /** 断言这批规则都没被命中。 */
    static void assertNoneMatched(ScanResult result, String... ruleIds) {
        for (String ruleId : ruleIds) {
            List<Finding> matched = findingsOf(result, ruleId);
            assertTrue(matched.isEmpty(), "不应命中规则 " + ruleId + "，实际命中: " + matched);
        }
    }

    /** 断言这批规则都带 product 标签、非空描述与 severity。 */
    static void assertProductMetadataPresent(String... ruleIds) {
        for (String ruleId : ruleIds) {
            Rule rule = loadRule(ruleId);
            assertNotNull(rule, "规则应能从内置规则集加载: " + ruleId);
            assertNotNull(rule.getSeverity(), "规则应有 severity: " + ruleId);
            assertFalse(rule.getDescription().isEmpty(), "规则应有 description: " + ruleId);
            assertTrue(rule.getTags().stream().anyMatch(tag -> tag.startsWith("product:")),
                    "规则应带 product 标签: " + ruleId);
        }
    }
}
