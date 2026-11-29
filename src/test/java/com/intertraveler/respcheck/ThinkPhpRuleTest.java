package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

/**
 * {@code rules/thinkphp.yaml} 的规则测试：ThinkPHP 相关规则。
 *
 * <p>用例里的报文取自 vulhub thinkphp 环境的复现请求，因此命中行为与真实攻击流量一致。
 */
class ThinkPhpRuleTest {

    private static final String[] RULE_IDS = {
            "RC-THINKPHP-INVOKEFUNCTION",
            "RC-THINKPHP-LANG-INCLUSION",
            "RC-THINKPHP-SQL-INJECTION",
    };

    @Test
    void matchesThinkPhpInvokeFunction() {
        String request = "GET /index.php?s=/Index/\\think\\app/invokefunction&function=call_user_func_array"
                + "&vars[0]=phpinfo&vars[1][]=-1 HTTP/1.1\r\nHost: your-ip:8080\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-THINKPHP-INVOKEFUNCTION");
        assertEquals(1, findings.size());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesThinkPhpLangInclusion() {
        String request = "GET /?+config-create+/&lang=../../../../../../../../../../../usr/local/lib/php/pearcmd"
                + "&/<?=phpinfo()?>+shell.php HTTP/1.1\r\nHost: localhost:8080\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-THINKPHP-LANG-INCLUSION");
        assertFalse(findings.isEmpty(), "lang 穿越与 pearcmd 两个特征应至少命中一个");
    }

    @Test
    void matchesThinkPhpSqlInjection() {
        String request = "GET /index.php?ids[0,updatexml(0,concat(0xa,user()),0)]=1 HTTP/1.1\r\n"
                + "Host: your-ip\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-THINKPHP-SQL-INJECTION").size());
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
