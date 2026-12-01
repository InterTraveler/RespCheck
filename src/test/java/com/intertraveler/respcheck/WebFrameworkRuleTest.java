package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code rules/web-framework.yaml} 的规则测试：Web 框架相关规则（Django / Rails / Flask）。
 *
 * <p>用例里的报文取自 vulhub 各框架环境的复现请求，因此命中行为与真实攻击流量一致。
 */
class WebFrameworkRuleTest {

    private static final String[] RULE_IDS = {
            "RC-DJANGO-SQLI-JSONFIELD",
            "RC-DJANGO-SQLI-TRUNC",
            "RC-DJANGO-SQLI-ORDERBY",
            "RC-RAILS-ACTION-PACK-TRAVERSAL",
            "RC-RAILS-ROBOTS-TRAVERSAL",
            "RC-FLASK-SSTI",
    };

    // ============ Django ============

    @Test
    void matchesDjangoJsonFieldSqlInjection() {
        String request = "GET /admin/vuln/collection/?detail__a%27b=123 HTTP/1.1\r\nHost: your-ip:8000\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-DJANGO-SQLI-JSONFIELD").size());
    }

    @Test
    void matchesDjangoTruncSqlInjection() {
        String request = "GET /?date=xxxx%27xxxx HTTP/1.1\r\nHost: your-ip:8000\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-DJANGO-SQLI-TRUNC").size());
    }

    @Test
    void matchesDjangoOrderBySqlInjection() {
        String request = "GET /vuln/?q=20) = 1 OR (select utl_inaddr.get_host_name("
                + "(SELECT version FROM v$instance)) from dual) is null HTTP/1.1\r\nHost: your-ip:8000\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-DJANGO-SQLI-ORDERBY").size());
    }

    // ============ Rails ============

    @Test
    void matchesRailsActionPackTraversal() {
        String request = "GET /assets/file:%2f%2f/usr/src/blog/app/assets/images/"
                + "%252e%252e/%252e%252e/etc/passwd HTTP/1.1\r\nHost: your-ip:3000\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-RAILS-ACTION-PACK-TRAVERSAL").size());
    }

    @Test
    void matchesRailsRobotsTraversal() {
        String request = "GET /robots HTTP/1.1\r\nHost: your-ip:3000\r\n"
                + "Accept: ../../../../../../../../etc/passwd{{\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-RAILS-ROBOTS-TRAVERSAL");
        assertEquals(1, findings.size());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    // ============ Flask ============

    @Test
    void plainArithmeticTemplateIsReportedByGenericRule() {
        String request = "GET /?name={{233*233}} HTTP/1.1\r\nHost: your-ip:8000\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-FLASK-SSTI").isEmpty(),
                "纯算术模板已归入通用模板注入规则，Flask 规则只认 __subclasses__ 特征");
        assertFalse(TestSupport.findingsOf(result, "RC-GENERIC-TEMPLATE-INJECTION").isEmpty());
    }

    @Test
    void matchesFlaskSstiSubclassesPayload() {
        String request = "GET /?name=%7B%25%20for%20c%20in%20%5B%5D.__class__.__base__.__subclasses__()%20%25%7D HTTP/1.1\r\n"
                + "Host: your-ip:8000\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-FLASK-SSTI").size());
    }

    /** 误报回归。 */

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
}
