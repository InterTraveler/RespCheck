package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code rules/app-platform.yaml} 的规则测试：应用平台相关规则
 * （Grafana / Confluence / Kibana / Mongo Express / Adminer / Gitea / Webmin /
 * Jupyter / CraftCMS / Drupal / Joomla）。
 *
 * <p>用例里的报文取自 vulhub 各漏洞环境的复现请求，因此命中行为与真实攻击流量一致。
 */
class AppPlatformRuleTest {

    private static final String[] RULE_IDS = {
            "RC-GRAFANA-PLUGIN-TRAVERSAL",
            "RC-GRAFANA-DS-QUERY-READBLOB",
            "RC-CONFLUENCE-OGNL",
            "RC-CONFLUENCE-SSRF",
            "RC-KIBANA-CONSOLE-INCLUDE",
            "RC-MONGOEXPRESS-NOEXEC",
            "RC-ADMINER-CONSOLE-EXPOSED",
            "RC-GITEA-LFS-PATH-TRAVERSAL",
            "RC-WEBMIN-COMMAND-INJECTION",
            "RC-JUPYTER-KERNEL-RCE",
            "RC-CRAFTCMS-OBJECT-INJECTION",
            "RC-DRUPAL-RCE",
            "RC-JOOMLA-CONFIG-EXPOSED",
    };

    // ============ Grafana / Confluence / Kibana ============

    @Test
    void matchesGrafanaPluginTraversal() {
        String request = "GET /public/plugins/alertlist/../../../../../../../../../../../../../etc/passwd HTTP/1.1\r\n"
                + "Host: your-ip:3000\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-GRAFANA-PLUGIN-TRAVERSAL").size());
    }

    @Test
    void matchesGrafanaReadBlob() {
        String request = "POST /api/ds/query?ds_type=__expr__&expression=true&requestId=Q100 HTTP/1.1\r\n"
                + "Host: your-ip:3000\r\nContent-Type: application/json\r\n\r\n"
                + "{\"queries\":[{\"refId\":\"A\",\"datasource\":{\"type\":\"__expr__\",\"uid\":\"__expr__\"},"
                + "\"type\":\"sql\",\"expression\":\"SELECT content FROM read_blob('/etc/passwd')\"}]}";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-GRAFANA-DS-QUERY-READBLOB");
        assertFalse(findings.isEmpty());
    }

    @Test
    void matchesConfluenceOgnl() {
        String request = "POST /pages/doenterpagevariables.action HTTP/1.1\r\nHost: your-ip:8090\r\n"
                + "Content-Type: application/x-www-form-urlencoded\r\n\r\n"
                + "queryString=%5cu0027%2b%7b233*233%7d%2b%5cu0027";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-CONFLUENCE-OGNL");
        assertFalse(findings.isEmpty());
    }

    @Test
    void confluenceOgnlRuleIgnoresPlainPageAction() {
        String request = "POST /pages/doenterpagevariables.action HTTP/1.1\r\nHost: your-ip:8090\r\n"
                + "Content-Type: application/x-www-form-urlencoded\r\n\r\n"
                + "queryString=pageId=123";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-CONFLUENCE-OGNL").isEmpty(),
                "正常页面浏览不应命中 OGNL 规则");
    }

    @Test
    void matchesConfluenceSsrf() {
        String request = "GET /plugins/servlet/gadgets/makeRequest?url=http://127.0.0.1:8080&gadget=test"
                + " HTTP/1.1\r\nHost: your-ip:8090\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-CONFLUENCE-SSRF").size());
    }

    @Test
    void matchesKibanaConsoleInclude() {
        String request = "GET /api/console/api_server?sense_version=%40%40SENSE_VERSION"
                + "&apis=../../../../../../../../../../../etc/passwd HTTP/1.1\r\nHost: your-ip:5601\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-KIBANA-CONSOLE-INCLUDE");
        assertFalse(findings.isEmpty());
    }

    // ============ Mongo Express / Adminer / Gitea / Webmin / Jupyter ============

    @Test
    void matchesMongoExpressNoEval() {
        String request = "POST /checkValid HTTP/1.1\r\nHost: your-ip\r\n"
                + "Content-Type: application/x-www-form-urlencoded\r\n\r\n"
                + "document=this.constructor.constructor(\"return process\")().mainModule.require"
                + "(\"child_process\").execSync(\"touch /tmp/success\")";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-MONGOEXPRESS-NOEXEC");
        assertFalse(findings.isEmpty());
        assertEquals("request.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesAdminerConsole() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                + "<!DOCTYPE html><html><head><title>Adminer</title></head></html>";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-ADMINER-CONSOLE-EXPOSED");
        assertEquals(1, findings.size());
        assertEquals("response.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesGiteaLfsTraversal() {
        String request = "POST /vulhub/repo.git/info/lfs/objects HTTP/1.1\r\nHost: your-ip:3000\r\n"
                + "Content-Type: application/json\r\n\r\n"
                + "{\"Oid\":\"....../../../etc/passwd\",\"Size\":1000000,\"User\":\"a\"}";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-GITEA-LFS-PATH-TRAVERSAL");
        assertFalse(findings.isEmpty());
    }

    @Test
    void matchesWebminCommandInjection() {
        String request = "POST /password_change.cgi HTTP/1.1\r\nHost: your-ip:10000\r\n"
                + "Content-Type: application/x-www-form-urlencoded\r\n\r\n"
                + "user=rootxx&pam=&expired=2&old=test|id&new1=test2&new2=test2";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-WEBMIN-COMMAND-INJECTION");
        assertFalse(findings.isEmpty());
    }

    @Test
    void matchesJupyterKernelRce() {
        String request = "POST /api/kernels?name=some$(touch${IFS}/tmp/success)base64&path= HTTP/1.1\r\n"
                + "Host: your-ip:8888\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertEquals(1, TestSupport.findingsOf(result, "RC-JUPYTER-KERNEL-RCE").size());
    }

    @Test
    void jupyterKernelRuleIgnoresOrdinaryKernelName() {
        String request = "POST /api/kernels?name=python3&path= HTTP/1.1\r\nHost: your-ip:8888\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-JUPYTER-KERNEL-RCE").isEmpty(),
                "普通内核名不应命中命令注入规则");
    }

    // ============ CraftCMS / Drupal / Joomla ============

    @Test
    void matchesCraftCmsObjectInjection() {
        String request = "POST /index.php?action=conditions/render HTTP/1.1\r\nHost: localhost:8088\r\n"
                + "Content-Type: application/json\r\n\r\n"
                + "{\n<?php\n@phpinfo(); __halt_compiler();\n?\n}";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-CRAFTCMS-OBJECT-INJECTION");
        assertFalse(findings.isEmpty());
    }

    @Test
    void matchesDrupalRce() {
        String request = "POST /user/register?element_parents=account/mail/%23value&ajax_form=1"
                + "&_wrapper_format=drupal_ajax HTTP/1.1\r\nHost: your-ip:8080\r\n"
                + "Content-Type: application/x-www-form-urlencoded\r\n\r\n"
                + "form_id=user_register_form&_drupal_ajax=1&mail[#post_render][]=exec"
                + "&mail[#type]=markup&mail[#markup]=id";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-DRUPAL-RCE");
        assertFalse(findings.isEmpty());
    }

    @Test
    void matchesJoomlaConfigExposed() {
        String request = "GET /api/index.php/v1/config/application?public=true HTTP/1.1\r\n"
                + "Host: your-ip:8080\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-JOOMLA-CONFIG-EXPOSED");
        assertEquals(1, findings.size());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    /** 收紧后的规则：正常运维操作不应命中。 */

    @Test
    void kibanaRuleIgnoresConsoleWithoutTraversal() {
        String request = "GET /api/console/api_server?sense_version=8.0.0&apis=core/http/request"
                + " HTTP/1.1\r\nHost: your-ip:5601\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-KIBANA-CONSOLE-INCLUDE").isEmpty(),
                "常规 Dev Tools 请求不应命中");
    }

    @Test
    void webminRuleIgnoresOrdinaryPasswordChange() {
        String request = "POST /password_change.cgi HTTP/1.1\r\nHost: your-ip:10000\r\n"
                + "Content-Type: application/x-www-form-urlencoded\r\n\r\n"
                + "user=rootxx&pam=&expired=2&old=oldpass&new1=newpass&new2=newpass";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-WEBMIN-COMMAND-INJECTION").isEmpty(),
                "正常改密不应命中");
    }

    @Test
    void craftCmsRuleIgnoresOrdinaryRender() {
        String request = "POST /index.php?action=conditions/render HTTP/1.1\r\nHost: localhost:8088\r\n"
                + "Content-Type: application/json\r\n\r\n"
                + "{\"config\":{\"name\":\"cart\",\"class\":[\"craft\\\\elements\\\\conditions\\\\DateArchivedCondition\"]}}";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-CRAFTCMS-OBJECT-INJECTION").isEmpty(),
                "正常条件渲染不应命中");
    }

    @Test
    void giteaLfsRuleIgnoresOrdinaryObjectRequest() {
        String request = "POST /vulhub/repo.git/info/lfs/objects HTTP/1.1\r\nHost: your-ip:3000\r\n"
                + "Content-Type: application/json\r\n\r\n"
                + "{\"Oid\":\"e2f2c0d6b1e6a1f0c0f0a1b2c3d4e5f60718293a4\",\"Size\":1000000,\"User\":\"a\"}";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-GITEA-LFS-PATH-TRAVERSAL").isEmpty(),
                "正常 LFS 下载不应命中");
    }

    @Test
    void grafanaRuleIgnoresOrdinaryExprQuery() {
        String request = "POST /api/ds/query?ds_type=__expr__&expression=true&requestId=Q100 HTTP/1.1\r\n"
                + "Host: your-ip:3000\r\nContent-Type: application/json\r\n\r\n"
                + "{\"queries\":[{\"refId\":\"A\",\"datasource\":{\"type\":\"__expr__\",\"uid\":\"__expr__\"},"
                + "\"type\":\"math\",\"expression\":\"$A + $B\"}]}";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-GRAFANA-DS-QUERY-READBLOB").isEmpty(),
                "Grafana 表达式数据源是常规用法，不应命中");
    }

    @Test
    void mongoExpressRuleIgnoresPlainCheckValid() {
        String request = "POST /checkValid HTTP/1.1\r\nHost: your-ip\r\n"
                + "Content-Type: application/x-www-form-urlencoded\r\n\r\n"
                + "document=%7B%22name%22%3A%22a%22%7D";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-MONGOEXPRESS-NOEXEC").isEmpty(),
                "正常 checkValid 调用不应命中");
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
