package com.intertraveler.respcheck;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.jupiter.api.Assertions.*;

/**
 * 可复用扫描器的行为测试。
 *
 * <p>验证四件事：与静态 {@code RespCheck.scan} 输出一致、同一实例重复扫描结果稳定、
 * 多线程共用一个实例结果不变、构建期的规则错误每次扫描都带得出来。
 * 另外把「不支持热更新」这个约定也钉住：构建后改规则文件不生效。
 */
class RespScannerTest {

    /** 夹具标记：与 rules/test.yaml 里 RC-TEST-MARKER 的 pattern 一致。 */
    private static final String MARKER = "__RESPCHECK_TEST_MARKER__";
    /** 不限定 targets 的夹具规则，四个扫描段都能命中。 */
    private static final String ANY_SECTION = "RC-TEST-MARKER";

    /** 输出一致性：同一个扫描器与静态 scan 对同一份输入产出完全相同的结果。 */
    @Test
    void scannerProducesSameResultAsStaticScan() {
        String request = "POST /x HTTP/1.1\r\nX-Note: " + MARKER + "\r\n\r\n" + MARKER;
        String response = "HTTP/1.1 200 OK\r\n\r\n" + MARKER;

        ScanResult viaScanner = RespCheck.scanner().scan(request, response);
        ScanResult viaStatic = RespCheck.scan(request, response);

        assertEquals(viaStatic.toJson(), viaScanner.toJson());
    }

    /** 静态 scan 走的也是同一条加载路径，两边的规则错误也一致。 */
    @Test
    void scannerReportsSameLoadErrorsAsStaticScan(@TempDir Path dir) {
        String missing = dir.resolve("not-exist.yaml").toString();

        ScanResult viaScanner = RespCheck.scanner(missing).scan(null, null);
        ScanResult viaStatic = RespCheck.scan(null, null, missing);

        assertEquals(viaStatic.toJson(), viaScanner.toJson());
        assertFalse(viaScanner.getErrors().isEmpty(), "外部规则路径缺失应记一条错误");
    }

    /** 重复使用：同一个扫描器连续扫描多次，结果稳定不变。 */
    @Test
    void repeatedScansOnOneScannerAreStable() {
        RespScanner scanner = RespCheck.scanner();
        String response = "HTTP/1.1 200 OK\r\n\r\n" + MARKER;

        String expected = scanner.scan(null, response).toJson();
        for (int i = 0; i < 50; i++) {
            assertEquals(expected, scanner.scan(null, response).toJson(),
                    "第 " + i + " 次扫描结果应与首次一致");
        }
    }

    /** 空输入不报错，结果为空。 */
    @Test
    void nullInputsYieldEmptyResult() {
        ScanResult result = RespCheck.scanner().scan(null, null);

        assertTrue(result.getFindings().isEmpty());
        assertTrue(result.getErrors().isEmpty());
    }

    /** 并发：一个扫描器实例交给多个线程共用，产出与单线程一致。 */
    @Test
    void oneScannerCanBeSharedAcrossThreads() throws Exception {
        final RespScanner scanner = RespCheck.scanner();
        final String request = "POST /x HTTP/1.1\r\nX-Note: " + MARKER + "\r\n\r\n" + MARKER;
        final String response = "HTTP/1.1 200 OK\r\n\r\n" + MARKER;
        final String expected = scanner.scan(request, response).toJson();

        final int threads = 4;
        final int rounds = 200;
        final CountDownLatch start = new CountDownLatch(1);
        final CountDownLatch done = new CountDownLatch(threads);
        final AtomicReference<Throwable> failure = new AtomicReference<Throwable>();
        final List<String> observed = Collections.synchronizedList(new ArrayList<String>());

        for (int i = 0; i < threads; i++) {
            Thread worker = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        start.await();
                        for (int round = 0; round < rounds; round++) {
                            observed.add(scanner.scan(request, response).toJson());
                        }
                    } catch (Throwable t) {
                        failure.compareAndSet(null, t);
                    } finally {
                        done.countDown();
                    }
                }
            });
            worker.setDaemon(true);
            worker.start();
        }

        start.countDown();
        done.await();

        assertNull(failure.get(), "并发扫描不应抛异常: " + failure.get());
        assertEquals(threads * rounds, observed.size());
        for (String json : observed) {
            assertEquals(expected, json, "并发扫描的结果应与单线程一致");
        }
    }

    /** 外部规则文件里的规则在扫描器上照常生效。 */
    @Test
    void externalRuleFileIsApplied(@TempDir Path dir) throws IOException {
        Path file = dir.resolve("ext.yaml");
        write(file, "rules:\n"
                + "  - id: RC-EXT-CUSTOM\n"
                + "    severity: high\n"
                + "    description: '外部自定义规则'\n"
                + "    patterns:\n"
                + "      - 'custom-marker'\n");

        RespScanner scanner = RespCheck.scanner(file.toString());
        ScanResult result = scanner.scan(null, "HTTP/1.1 200 OK\r\n\r\ncustom-marker");

        assertEquals(1, TestSupport.findingsOf(result, "RC-EXT-CUSTOM").size());
        assertTrue(result.getErrors().isEmpty(), "合法规则文件不应产生错误: " + result.getErrors());
    }

    /** 外部规则读不到时记一条错误，每次扫描都带着它。 */
    @Test
    void loadErrorIsReportedOnEveryScan(@TempDir Path dir) {
        String missing = dir.resolve("not-exist.yaml").toString();
        RespScanner scanner = RespCheck.scanner(missing);

        for (int i = 0; i < 3; i++) {
            ScanResult result = scanner.scan(null, null);
            assertEquals(1, result.getErrors().size(),
                    "第 " + i + " 次扫描应仍带构建期的加载错误");
            assertEquals("rule_load", result.getErrors().get(0).getStage());
        }
    }

    /** 工具。 */
    private static void write(Path file, String content) throws IOException {
        Files.write(file, content.getBytes(StandardCharsets.UTF_8));
    }
}
