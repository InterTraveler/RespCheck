package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;

/**
 * {@code rules/php.yaml} 的规则测试：PHP 相关规则。
 *
 * <p>用例里的报文取自 vulhub php 环境的复现请求，因此命中行为与真实攻击流量一致。
 */
class PhpRuleTest {

    private static final String[] RULE_IDS = {
            "RC-PHP-CGI-QUERY-STRING-RCE",
            "RC-PHP-CGI-SOURCE-LEAK",
            "RC-PHP-8-1-BACKDOOR",
            "RC-PHPUNIT-EVAL-STDIN",
            "RC-PHP-XXE",
    };

    @Test
    void matchesPhpCgiQueryStringRce() {
        String request = "POST /index.php?-d+allow_url_include%3don+-d+auto_prepend_file%3dphp%3a//input HTTP/1.1\r\n"
                + "Host: example.com\r\nContent-Type: application/x-www-form-urlencoded\r\n\r\n"
                + "<?php echo shell_exec(\"id\"); ?>";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-PHP-CGI-QUERY-STRING-RCE");
        assertEquals(1, findings.size());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesPhpCgiSourceLeak() {
        String request = "GET /index.php?-s HTTP/1.1\r\nHost: example.com\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-PHP-CGI-SOURCE-LEAK").size());
    }

    @Test
    void matchesPhp81Backdoor() {
        String request = "GET /index.php?%ADd+allow_url_include%1+%ADd+auto_prepend_file%3dphp://input HTTP/1.1\r\n"
                + "Host: example.com\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-PHP-8-1-BACKDOOR").size());
    }

    @Test
    void matchesPhpUnitEvalStdin() {
        String request = "POST /vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php HTTP/1.1\r\n"
                + "Host: your-ip:8080\r\n\r\n<?php system($_GET['c']); ?>";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-PHPUNIT-EVAL-STDIN").size());
    }

    @Test
    void matchesPhpXxe() {
        String request = "POST /upload HTTP/1.1\r\nContent-Type: application/xml\r\n\r\n"
                + "<?xml version=\"1.0\"?><!DOCTYPE foo [<!ENTITY xxe SYSTEM \"file:///etc/passwd\">]>";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-PHP-XXE");
        assertEquals(1, findings.size());
        assertEquals("request.body", findings.get(0).getTargets().get(0));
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
