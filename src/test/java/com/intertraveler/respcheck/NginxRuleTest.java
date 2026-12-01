package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code rules/nginx.yaml} 的规则测试：alias 指令路径穿越 / stub_status 状态页 / 配置文件泄露。
 *
 * <p>用例里的报文取自 nginx 各配置形态下的真实响应与请求，因此命中行为与真实攻击流量一致；
 * 「不命中」用例给出的是形态相近但无害的业务流量。
 */
class NginxRuleTest {

    private static final String[] RULE_IDS = {
            "RC-NGINX-ALIAS-TRAVERSAL",
            "RC-NGINX-STATUS-EXPOSED",
            "RC-NGINX-CONFIG-EXPOSURE",
    };

    // ============ alias 路径穿越 ============

    @Test
    void matchesAliasTraversalWithStickyDotDot() {
        String request = "GET /static../etc/passwd HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-NGINX-ALIAS-TRAVERSAL");
        assertEquals(1, findings.size());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
        assertTrue(findings.get(0).getMatch().contains(".."), findings.get(0).getMatch());
    }

    @Test
    void matchesAliasTraversalWithEncodedDotDot() {
        String request = "GET /static%2e%2e/etc/passwd HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-NGINX-ALIAS-TRAVERSAL").size());
    }

    @Test
    void doesNotMatchNormalizedRelativePath() {
        String request = "GET /a/b/../c HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-NGINX-ALIAS-TRAVERSAL").isEmpty(),
                "中间带分隔符的规范化路径不应命中");
    }

    @Test
    void doesNotMatchOrdinaryStaticPath() {
        String request = "GET /static/css/site.css HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-NGINX-ALIAS-TRAVERSAL").isEmpty(),
                "普通静态资源路径不应命中");
    }

    // ============ stub_status 状态页 ============

    @Test
    void matchesStubStatusPage() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                + "Active connections: 291 \r\n"
                + "server accepts handled requests\r\n"
                + " 16630948 16630948 30670496 \r\n"
                + "Reading: 6 Writing: 179 Waiting: 106 \r\n";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-NGINX-STATUS-EXPOSED");
        assertEquals(3, findings.size(), "三个 stub_status 专有字段各命中一次");
        assertEquals("response.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void doesNotMatchOrdinaryResponseBody() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"code\":0,\"msg\":\"ok\",\"data\":{\"active_connections\":12}}";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-NGINX-STATUS-EXPOSED").isEmpty(),
                "普通业务响应不应命中状态页规则");
    }

    // ============ 配置文件泄露 ============

    @Test
    void matchesConfigBlockWithListenDirective() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                + "server {\r\n"
                + "    listen 8080;\r\n"
                + "    server_name demo.local;\r\n"
                + "}\r\n";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-NGINX-CONFIG-EXPOSURE");
        assertEquals(1, findings.size());
        assertEquals("response.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesConfigBlockWithRootDirective() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                + "server {\r\n"
                + "    server_name demo.local;\r\n"
                + "    root /var/www/html;\r\n"
                + "}\r\n";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-NGINX-CONFIG-EXPOSURE").size());
    }

    @Test
    void doesNotMatchJsonContainingServerKey() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"server\":{\"listen\":8080,\"root\":\"/srv/app\"},\"code\":0}";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-NGINX-CONFIG-EXPOSURE").isEmpty(),
                "JSON 里的 server 字段不是 nginx 配置块，不应命中");
    }

    // ============ 误报回归 ============

    @Test
    void ordinaryTrafficTriggersNoRule() {
        ScanResult result = TestSupport.scanOrdinaryTraffic();

        TestSupport.assertNoneMatched(result, RULE_IDS);
    }

    /** 形态相近的业务流量同样一条都不该命中。 */
    @Test
    void harmlessBusinessTrafficTriggersNoRule() {
        String request = "GET /api/v1/orders?page=1 HTTP/1.1\r\nHost: shop.example.com\r\n\r\n";
        String response = "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: application/json\r\n\r\n"
                + "{\"code\":0,\"server\":{\"listen\":8080,\"root\":\"/srv/app\"},"
                + "\"active_connections\":12,\"Reading\":3,\"data\":{\"id\":88123}}";

        ScanResult result = RespCheck.scan(request, response);

        TestSupport.assertNoneMatched(result, RULE_IDS);
    }

    // ============ 元数据 ============

    @Test
    void everyRuleIsLoadableFromBuiltinRuleSet() {
        for (String ruleId : RULE_IDS) {
            assertNotNull(TestSupport.loadRule(ruleId), "规则应能从内置规则集加载: " + ruleId);
        }
    }

    @Test
    void everyRuleCarriesProductTagAndDescription() {
        TestSupport.assertProductMetadataPresent(RULE_IDS);
    }

    @Test
    void aliasTraversalRuleCarriesCveTag() {
        Rule rule = TestSupport.loadRule("RC-NGINX-ALIAS-TRAVERSAL");

        assertNotNull(rule);
        assertEquals(Rule.Severity.HIGH, rule.getSeverity());
        assertEquals("exposure", rule.getCategory());
        assertTrue(rule.getTags().contains("cve:CVE-2020-11724"), rule.getTags().toString());
        assertTrue(rule.getTags().contains("product:nginx"), rule.getTags().toString());
        assertEquals(1, rule.getTargets().size());
        assertTrue(rule.getTargets().contains("request.headers"), rule.getTargets().toString());
    }
}
