package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * {@code rules/infrastructure.yaml} 的规则测试：Docker / Kubernetes / etcd / Consul / Jolokia /
 * Prometheus / Redis / MongoDB / Memcached / RabbitMQ。
 *
 * <p>用例里的报文取自各组件未授权访问与已知利用的真实响应形态，因此命中行为与真实攻击流量一致；
 * 「不命中」用例给出的是形态相近但无害的业务流量。
 */
class InfrastructureRuleTest {

    private static final String[] RULE_IDS = {
            "RC-DOCKER-API-EXPOSED",
            "RC-DOCKER-API-EXEC",
            "RC-KUBERNETES-API-EXPOSED",
            "RC-KUBECONFIG-EXPOSED",
            "RC-ETCD-EXPOSED",
            "RC-CONSUL-EXPOSED",
            "RC-JOLOKIA-EXEC",
            "RC-PROMETHEUS-EXPOSED",
            "RC-REDIS-UNAUTH-EXPOSED",
            "RC-REDIS-LUA-RCE",
            "RC-MONGODB-UNAUTH-EXPOSED",
            "RC-MEMCACHED-EXPOSED",
            "RC-RABBITMQ-MANAGEMENT-EXPOSED",
    };

    // ============ Docker ============

    @Test
    void matchesDockerRegistryApiHeader() {
        String response = "HTTP/1.1 200 OK\r\n"
                + "Docker-Distribution-Api-Version: registry/2.0\r\n"
                + "Content-Type: application/json\r\n\r\n";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-DOCKER-API-EXPOSED");
        assertEquals(1, findings.size());
        assertEquals("response.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesDockerInfoStructure() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"ID\":\"X4Y\",\"Containers\":11,\"Images\":14,\"Driver\":\"overlay2\","
                + "\"MemoryLimit\":true,\"SwapLimit\":false}";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-DOCKER-API-EXPOSED");
        assertEquals(1, findings.size());
        assertEquals("response.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesDockerContainerListItem() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "[{\"Id\":\"9c4f2a1b7d3e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8\","
                + "\"Names\":[\"/web\"],\"Image\":\"nginx\",\"Command\":\"nginx -g daemon off;\","
                + "\"Created\":1699999999,\"State\":\"running\"}]";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-DOCKER-API-EXPOSED").size());
    }

    @Test
    void doesNotMatchBusinessJsonWithContainerKeys() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"containers\":2,\"images\":5,\"id\":\"A-1002\",\"name\":\"web\"}";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-DOCKER-API-EXPOSED").isEmpty(),
                "小写的业务字段名不应命中 Docker 结构");
    }

    @Test
    void matchesDockerExecEndpoint() {
        String request = "POST /v1.41/containers/9c4f2a1b7d3e5f60718293a4b5c6d7e8f90a1b2c/exec HTTP/1.1\r\n"
                + "Host: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-DOCKER-API-EXEC");
        assertEquals(1, findings.size());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesDockerExecCreatePayload() {
        String request = "POST /v1.41/containers/9c4f2a1b7d3e5f60718293a4b5c6d7e8f90a1b2c/exec HTTP/1.1\r\n"
                + "Host: demo.local\r\nContent-Type: application/json\r\n\r\n"
                + "{\"AttachStdin\":false,\"AttachStdout\":true,\"Tty\":true,\"Cmd\":[\"/bin/sh\"]}";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-DOCKER-API-EXEC");
        assertEquals(2, findings.size(), "exec 端点与 exec 创建体的 shell 命令是两个独立证据");
        assertEquals("request.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesDockerPrivilegedHostConfig() {
        String request = "POST /v1.41/containers/create HTTP/1.1\r\nHost: demo.local\r\n"
                + "Content-Type: application/json\r\n\r\n"
                + "{\"Image\":\"alpine\",\"HostConfig\":{\"Privileged\":true},\"Cmd\":[\"sleep\",\"3600\"]}";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-DOCKER-API-EXEC");
        assertEquals(1, findings.size());
        assertEquals("request.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void doesNotMatchOrdinaryContainersEndpoint() {
        String request = "POST /api/v1/containers HTTP/1.1\r\nHost: demo.local\r\n"
                + "Content-Type: application/json\r\n\r\n"
                + "{\"Cmd\":[\"/bin/sh\"],\"Image\":\"alpine\"}";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-DOCKER-API-EXEC").isEmpty(),
                "普通容器创建接口与没有逃逸参数的 Cmd 不应命中");
    }

    @Test
    void dockerExecRuleDeclaresBlockMarkerAsExcludes() {
        String request = "POST /v1.41/containers/9c4f2a1b7d3e5f60718293a4b5c6d7e8f90a1b2c/exec HTTP/1.1\r\n"
                + "User-Agent: Mozilla/5.0 waf blocked\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-DOCKER-API-EXEC").isEmpty(),
                "excludes 应在本段内抑制该规则");
    }

    // ============ Kubernetes ============

    @Test
    void matchesKubernetesResourceListKind() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"kind\":\"SecretList\",\"apiVersion\":\"v1\",\"metadata\":{\"resourceVersion\":\"1024\"},"
                + "\"items\":[]}";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-KUBERNETES-API-EXPOSED");
        assertEquals(1, findings.size());
        assertEquals("response.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesKubernetesSecretsEndpoint() {
        String request = "GET /api/v1/secrets HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-KUBERNETES-API-EXPOSED");
        assertEquals(1, findings.size());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void doesNotMatchKubernetesManifestOrBusinessApi() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"kind\":\"Deployment\",\"apiVersion\":\"apps/v1\"}";
        String request = "GET /api/v1/orders HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, response);

        assertTrue(TestSupport.findingsOf(result, "RC-KUBERNETES-API-EXPOSED").isEmpty(),
                "Deployment 清单与普通业务接口不应命中");
    }

    @Test
    void matchesKubeconfigStructure() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/yaml\r\n\r\n"
                + "apiVersion: v1\r\n"
                + "clusters:\r\n"
                + "- cluster:\r\n"
                + "    server: https://10.0.0.1:6443\r\n"
                + "users:\r\n"
                + "- name: admin\r\n";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-KUBECONFIG-EXPOSED");
        assertEquals(1, findings.size());
        assertEquals("response.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesKubeconfigCertificateData() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                + "certificate-authority-data: LS0tLS1CRUdJTiBDRVJUSUZJQ0FURS0tLS0tCk1JSUJkZW1D\n";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(1, TestSupport.findingsOf(result, "RC-KUBECONFIG-EXPOSED").size());
    }

    @Test
    void doesNotMatchPlainYamlWithoutClustersAndUsers() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/yaml\r\n\r\n"
                + "apiVersion: v1\r\n"
                + "kind: Service\r\n"
                + "metadata:\r\n"
                + "  name: web\r\n";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-KUBECONFIG-EXPOSED").isEmpty(),
                "没有 clusters 与 users 的普通 YAML 不应命中");
    }

    // ============ etcd ============

    @Test
    void matchesEtcdVersionResponse() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"etcdserver\":\"3.5.9\",\"etcdcluster\":\"etcd-cluster\",\"etcdversion\":\"3.5.9\"}";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-ETCD-EXPOSED");
        assertEquals(2, findings.size(), "etcdserver 与 etcdversion 是两个独立的 etcd 专有字段");
        assertEquals("response.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesEtcdV2KeysEndpoint() {
        String request = "GET /v2/keys/registry HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-ETCD-EXPOSED");
        assertEquals(1, findings.size());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void doesNotMatchEtcdLookalikeKeys() {
        String request = "GET /v2/keyboards HTTP/1.1\r\nHost: demo.local\r\n\r\n";
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"etcdserver_hint\":\"none\",\"server\":\"demo\"}";

        ScanResult result = RespCheck.scan(request, response);

        assertTrue(TestSupport.findingsOf(result, "RC-ETCD-EXPOSED").isEmpty(),
                "相近的普通路径与字段名不应命中");
    }

    // ============ Consul ============

    @Test
    void matchesConsulAgentSelfStructure() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"Config\":{\"Datacenter\":\"dc1\",\"NodeName\":\"server-01\",\"NodeID\":\"9f2a\","
                + "\"Version\":\"1.17.0\"},\"Member\":{\"Name\":\"server-01\"}}";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-CONSUL-EXPOSED");
        assertEquals(1, findings.size());
        assertEquals("response.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesConsulRecursiveKvRead() {
        String request = "GET /v1/kv/config/?recurse HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-CONSUL-EXPOSED");
        assertEquals(1, findings.size());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void doesNotMatchConsulSingleKeyRead() {
        String request = "GET /v1/kv/config/app HTTP/1.1\r\nHost: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-CONSUL-EXPOSED").isEmpty(),
                "读取单个键但没有 recurse 不应命中");
    }

    // ============ Jolokia ============

    @Test
    void matchesJolokiaExecRequest() {
        String request = "POST /jolokia HTTP/1.1\r\nHost: demo.local\r\n"
                + "Content-Type: application/json\r\n\r\n"
                + "{\"type\":\"exec\",\"mbean\":\"com.sun.management:type=DiagnosticCommand\","
                + "\"operation\":\"vmSystemProperties\",\"arguments\":[[\"-c\",\"id\"]]}";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-JOLOKIA-EXEC");
        assertEquals(1, findings.size());
        assertEquals("request.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesJolokiaExecEndpoint() {
        String request = "GET /jolokia/exec/com.sun.management:type=DiagnosticCommand/vmSystemProperties HTTP/1.1\r\n"
                + "Host: demo.local\r\n\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-JOLOKIA-EXEC");
        assertEquals(1, findings.size());
        assertEquals("request.headers", findings.get(0).getTargets().get(0));
    }

    @Test
    void doesNotMatchJolokiaReadOnlyCall() {
        String request = "POST /jolokia HTTP/1.1\r\nHost: demo.local\r\n"
                + "Content-Type: application/json\r\n\r\n"
                + "{\"type\":\"read\",\"mbean\":\"java.lang:type=Memory\",\"attribute\":\"HeapMemoryUsage\"}";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-JOLOKIA-EXEC").isEmpty(),
                "只读的 read 调用不应命中");
    }

    // ============ Prometheus ============

    @Test
    void matchesPrometheusTargetsStructure() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"status\":\"success\",\"data\":{\"activeTargets\":[{\"scrapePool\":\"node\","
                + "\"scrapeUrl\":\"http://10.0.0.9:9100/metrics\",\"health\":\"up\"}]}}";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-PROMETHEUS-EXPOSED");
        assertEquals(3, findings.size(), "scrapePool、scrapeUrl 与 activeTargets 各命中一次");
        assertEquals("response.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void doesNotMatchPrometheusLookalikeFields() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"pool\":\"node\",\"url\":\"http://10.0.0.9:9100/metrics\",\"health\":\"up\"}";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-PROMETHEUS-EXPOSED").isEmpty(),
                "没有 scrapePool 与 scrapeUrl 的普通监控数据不应命中");
    }

    // ============ Redis ============

    @Test
    void matchesRedisNoAuthError() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                + "-NOAUTH Authentication required.\r\n";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-REDIS-UNAUTH-EXPOSED");
        assertEquals(1, findings.size());
        assertEquals("response.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesRedisInfoOutput() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                + "redis_version:7.0.11\r\nredis_mode:standalone\r\nos:Linux 5.10\r\n";

        ScanResult result = RespCheck.scan(null, response);

        assertEquals(2, TestSupport.findingsOf(result, "RC-REDIS-UNAUTH-EXPOSED").size(),
                "INFO 里的版本与模式是两个独立的 Redis 专有字段");
    }

    @Test
    void doesNotMatchBusinessCachePayload() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"cache_version\":\"1.0\",\"mode\":\"fast\",\"data\":[]}";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-REDIS-UNAUTH-EXPOSED").isEmpty(),
                "形近的业务字段不应命中");
    }

    @Test
    void matchesRedisLuaEvalPayload() {
        String request = "POST / HTTP/1.1\r\nHost: demo.local\r\n\r\n"
                + "EVAL \"return redis.call('do', 'file', 'read', '/etc/passwd')\" 0";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-REDIS-LUA-RCE");
        assertEquals(1, findings.size());
        assertEquals("request.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesRedisRespEvalCommand() {
        String request = "POST / HTTP/1.1\r\nHost: demo.local\r\n\r\n"
                + "*3\r\n$4\r\nEVAL\r\n$30\r\nreturn redis.call('get','key')\r\n$1\r\n0\r\n";

        ScanResult result = RespCheck.scan(request, null);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-REDIS-LUA-RCE");
        assertEquals(1, findings.size());
        assertEquals("request.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void doesNotMatchExpressionUsingEvalKeyword() {
        String request = "POST /api/v1/orders HTTP/1.1\r\nHost: demo.local\r\n"
                + "Content-Type: application/json\r\n\r\n"
                + "{\"expression\":\"eval(price)\",\"qty\":3}";

        ScanResult result = RespCheck.scan(request, null);

        assertTrue(TestSupport.findingsOf(result, "RC-REDIS-LUA-RCE").isEmpty(),
                "业务里的 eval 关键字不应命中");
    }

    // ============ MongoDB ============

    @Test
    void matchesMongoDbHandshakeResponse() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"ismaster\":true,\"isWritablePrimary\":true,\"maxBsonObjectSize\":16777216,"
                + "\"maxMessageSizeBytes\":48000000,\"maxWriteBatchSize\":100000,"
                + "\"logicalSessionTimeoutMinutes\":30,\"connectionId\":12,"
                + "\"minWireVersion\":0,\"maxWireVersion\":17,\"readOnly\":false}";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-MONGODB-UNAUTH-EXPOSED");
        assertEquals(3, findings.size(),
                "两个握手标志与线协议版本字段是三个独立的 MongoDB 专有证据");
    }

    @Test
    void doesNotMatchBusinessDocument() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"isMaster\":false,\"maxItems\":20,\"records\":[]}";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-MONGODB-UNAUTH-EXPOSED").isEmpty(),
                "isMaster 为 false 的普通文档不应命中");
    }

    // ============ Memcached ============

    @Test
    void matchesMemcachedStatLines() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                + "STAT pid 1234\r\nSTAT uptime 3600\r\nSTAT curr_items 0\r\nEND\r\n";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-MEMCACHED-EXPOSED");
        assertEquals(3, findings.size(), "三条 STAT 统计行都应命中");
        assertEquals("response.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void doesNotMatchLowercaseStatLine() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n\r\n"
                + "stat request_count 42\r\nstat latency_ms 3\r\n";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-MEMCACHED-EXPOSED").isEmpty(),
                "小写的统计行不是 Memcached 文本协议格式");
    }

    // ============ RabbitMQ ============

    @Test
    void matchesRabbitMqManagementPage() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n"
                + "<html><head><title>RabbitMQ Management</title></head><body>overview</body></html>";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-RABBITMQ-MANAGEMENT-EXPOSED");
        assertEquals(1, findings.size());
        assertEquals("response.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void matchesRabbitMqDefinitionsExport() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"users\":[],\"vhosts\":[{\"name\":\"/\"}],\"queues\":[],"
                + "\"exchanges\":[],\"bindings\":[]}";

        ScanResult result = RespCheck.scan(null, response);

        List<Finding> findings = TestSupport.findingsOf(result, "RC-RABBITMQ-MANAGEMENT-EXPOSED");
        assertEquals(1, findings.size());
        assertEquals("response.body", findings.get(0).getTargets().get(0));
    }

    @Test
    void doesNotMatchRabbitMqLookalikeJson() {
        String response = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n"
                + "{\"vhosts\":null,\"queues_total\":3,\"exchange_rate\":0.5}";

        ScanResult result = RespCheck.scan(null, response);

        assertTrue(TestSupport.findingsOf(result, "RC-RABBITMQ-MANAGEMENT-EXPOSED").isEmpty(),
                "缺少 exchanges 与 queues 的普通 JSON 不应命中");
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
        String request = "POST /api/v1/orders?page=1 HTTP/1.1\r\n"
                + "Host: shop.example.com\r\n"
                + "User-Agent: Mozilla/5.0\r\n"
                + "Content-Type: application/json\r\n\r\n"
                + "{\"sku\":\"A-1002\",\"qty\":3,\"containers\":[\"small\"],\"images\":2,"
                + "\"cmd\":\"ship\",\"script\":\"eval(price)\",\"version\":\"1.0\",\"mode\":\"fast\"}";
        String response = "HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: application/json\r\n\r\n"
                + "{\"code\":0,\"data\":{\"vhosts\":1,\"queues_total\":3,\"pool\":\"node\","
                + "\"url\":\"http://a/b\",\"active_connections\":12,\"readOnly\":false},\"version\":\"1.0\"}";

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
    void dockerExecRuleCarriesInjectionCategoryAndPayloadMethod() {
        Rule rule = TestSupport.loadRule("RC-DOCKER-API-EXEC");

        assertNotNull(rule);
        assertEquals(Rule.Severity.CRITICAL, rule.getSeverity());
        assertEquals("injection", rule.getCategory());
        assertTrue(rule.getTags().contains("method:payload"), rule.getTags().toString());
        assertEquals(1, rule.getExcludes().size());
    }

    @Test
    void kubeconfigRuleCarriesCredentialCategory() {
        Rule rule = TestSupport.loadRule("RC-KUBECONFIG-EXPOSED");

        assertNotNull(rule);
        assertEquals(Rule.Severity.CRITICAL, rule.getSeverity());
        assertEquals("credentials", rule.getCategory());
        assertTrue(rule.getTags().contains("method:credential-leak"), rule.getTags().toString());
    }

    @Test
    void redisLuaRuleCarriesCveTag() {
        Rule rule = TestSupport.loadRule("RC-REDIS-LUA-RCE");

        assertNotNull(rule);
        assertTrue(rule.getTags().contains("cve:CVE-2022-0543"), rule.getTags().toString());
        assertTrue(rule.getTags().contains("product:redis"), rule.getTags().toString());
    }

    @Test
    void exposureRulesRestrictTargetsToResponseSide() {
        Rule rule = TestSupport.loadRule("RC-DOCKER-API-EXPOSED");

        assertNotNull(rule);
        assertEquals("exposure", rule.getCategory());
        assertTrue(rule.getTargets().contains("response.headers"), rule.getTargets().toString());
        assertTrue(rule.getTargets().contains("response.body"), rule.getTargets().toString());
        assertFalse(rule.getTargets().contains("request.headers"), rule.getTargets().toString());
    }
}
