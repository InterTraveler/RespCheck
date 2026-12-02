package com.intertraveler.respcheck.cli;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.intertraveler.respcheck.Finding;
import com.intertraveler.respcheck.RespCheck;
import com.intertraveler.respcheck.RespScanner;
import com.intertraveler.respcheck.ScanResult;

import java.io.ByteArrayOutputStream;
import java.io.FileDescriptor;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.io.UnsupportedEncodingException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.zip.GZIPInputStream;

/**
 * 命令行入口：把 HTTP 请求/响应报文交给库扫描，stdout 输出一份 JSON。
 *
 * <p>就这一件事：读报文 → 调 {@link RespCheck} 扫描 → 打印结果。规则集怎么加载、
 * 命中怎么判定、结果怎么排序，全是库的事，这里不重复实现。额外只做 gzip 解码
 * （抓包常见压缩，抓包不解压等于漏扫）和 stdout 固定 UTF-8。
 *
 * <p>退出码：0 干净、1 有命中、2 用法或输入错、3 规则集有错（结果不完整）。
 */
public final class RespCheckCli {

    /** 退出码：扫描完成，无命中，无规则错误。 */
    public static final int EXIT_CLEAN = 0;
    /** 退出码：扫描完成，有命中。 */
    public static final int EXIT_FINDINGS = 1;
    /** 退出码：用法错误或输入读取失败。 */
    public static final int EXIT_USAGE = 2;
    /** 退出码：扫描完成，但规则加载/校验/编译有错误，结果不完整。 */
    public static final int EXIT_RULE_ERRORS = 3;

    private static final ObjectMapper MAPPER = new ObjectMapper();

    private RespCheckCli() {
    }

    public static void main(String[] args) {
        forceUtf8Stdout();
        int code = run(args);
        System.out.flush();
        System.err.flush();
        System.exit(code);
    }

    /**
     * 跑一次扫描，返回退出码。
     *
     * <p>用法错误与输入读取失败都收敛成 {@link #EXIT_USAGE}，不向外抛异常，
     * 这样调用方只需要看退出码。
     */
    static int run(String[] args) {
        String requestFile = null;
        String responseFile = null;
        String rulesPath = null;
        boolean requestStdin = false;
        boolean responseStdin = false;

        try {
            for (int i = 0; i < args.length; i++) {
                String arg = args[i];
                if ("-r".equals(arg) || "--request".equals(arg)) {
                    requestFile = value(args, ++i, arg);
                } else if ("-s".equals(arg) || "--response".equals(arg)) {
                    responseFile = value(args, ++i, arg);
                } else if ("--request-stdin".equals(arg)) {
                    requestStdin = true;
                } else if ("--response-stdin".equals(arg)) {
                    responseStdin = true;
                } else if ("--rules".equals(arg)) {
                    rulesPath = value(args, ++i, arg);
                } else if ("-h".equals(arg) || "--help".equals(arg)) {
                    printUsage(System.out);
                    return EXIT_CLEAN;
                } else {
                    throw new IllegalArgumentException("unknown argument: " + arg);
                }
            }
            if (requestStdin && responseStdin) {
                throw new IllegalArgumentException("--request-stdin and --response-stdin cannot both be used");
            }
            if (requestFile == null && responseFile == null && !requestStdin && !responseStdin) {
                throw new IllegalArgumentException("nothing to scan: provide --request and/or --response");
            }

            List<String> notes = new ArrayList<>();
            String request = null;
            String response = null;
            if (requestFile != null || requestStdin) {
                request = decode(readSource(requestFile, requestStdin, "request"), notes, "request");
            }
            if (responseFile != null || responseStdin) {
                response = decode(readSource(responseFile, responseStdin, "response"), notes, "response");
            }

            RespScanner scanner = RespCheck.scanner(rulesPath);
            ScanResult result = scanner.scan(request, response);
            List<Finding> findings = result.getFindings();

            System.out.println(toJson(findings, result.getErrors(), notes));

            if (!result.getErrors().isEmpty()) {
                return EXIT_RULE_ERRORS;
            }
            return findings.isEmpty() ? EXIT_CLEAN : EXIT_FINDINGS;
        } catch (IllegalArgumentException e) {
            System.err.println("error: " + e.getMessage());
            System.err.println();
            printUsage(System.err);
            return EXIT_USAGE;
        } catch (IOException e) {
            System.err.println("error: cannot read input: " + e.getMessage());
            return EXIT_USAGE;
        }
    }

    // ------------------------------------------------------------------ 输出

    private static String toJson(List<Finding> findings, List<ScanResult.ScanError> errors, List<String> notes) {
        ObjectNode root = MAPPER.createObjectNode();
        root.put("tool", "respcheck");

        ArrayNode array = root.putArray("findings");
        for (Finding finding : findings) {
            ObjectNode node = array.addObject();
            node.put("id", finding.getId());
            ArrayNode targets = node.putArray("targets");
            for (String target : finding.getTargets()) {
                targets.add(target);
            }
            node.put("match", finding.getMatch());
            ArrayNode tags = node.putArray("tags");
            for (String tag : finding.getTags()) {
                tags.add(tag);
            }
            node.put("description", finding.getDescription());
        }

        ArrayNode errorArray = root.putArray("errors");
        for (ScanResult.ScanError error : errors) {
            ObjectNode node = errorArray.addObject();
            node.put("stage", error.getStage());
            node.put("source", error.getSource());
            if (error.getRuleId() != null) {
                node.put("ruleId", error.getRuleId());
            }
            node.put("message", error.getMessage());
        }

        ObjectNode summary = root.putObject("summary");
        summary.put("findings", findings.size());
        summary.put("ruleErrors", errors.size());

        ArrayNode noteArray = root.putArray("notes");
        for (String note : notes) {
            noteArray.add(note);
        }

        try {
            return MAPPER.writerWithDefaultPrettyPrinter().writeValueAsString(root);
        } catch (IOException e) {
            throw new IllegalStateException("failed to serialize output", e);
        }
    }

    // ------------------------------------------------------------------ 输入

    private static String value(String[] args, int index, String option) {
        if (index >= args.length) {
            throw new IllegalArgumentException(option + " requires a value");
        }
        return args[index];
    }

    private static byte[] readSource(String file, boolean stdin, String what) throws IOException {
        if (stdin) {
            return readAll(System.in);
        }
        Path path = Paths.get(file);
        if (!Files.exists(path)) {
            throw new IllegalArgumentException(what + " file not found: " + file);
        }
        return Files.readAllBytes(path);
    }

    /**
     * 解码一份报文：整体 gzip 就整体解压；否则切出头体，体是 gzip 就只解压体。
     *
     * <p>切分规则与库内 {@code MessageParser} 一致（取第一个空行，\r\n\r\n 优先于 \n\n），
     * 保证解压的是库真正会扫的那一段。
     */
    private static String decode(byte[] raw, List<String> notes, String what) throws IOException {
        if (isGzip(raw)) {
            notes.add(what + ": gzip-compressed message");
            return new String(gunzip(raw), StandardCharsets.UTF_8);
        }
        int crlf = indexOf(raw, "\r\n\r\n".getBytes(StandardCharsets.UTF_8));
        int lf = indexOf(raw, "\n\n".getBytes(StandardCharsets.UTF_8));
        int index;
        int separatorLength;
        if (crlf >= 0 && (lf < 0 || crlf <= lf)) {
            index = crlf;
            separatorLength = 4;
        } else if (lf >= 0) {
            index = lf;
            separatorLength = 2;
        } else {
            return new String(raw, StandardCharsets.UTF_8);
        }

        byte[] head = Arrays.copyOfRange(raw, 0, index);
        byte[] separator = Arrays.copyOfRange(raw, index, index + separatorLength);
        byte[] body = Arrays.copyOfRange(raw, index + separatorLength, raw.length);
        if (isGzip(body)) {
            notes.add(what + ": gzip-compressed body");
            body = gunzip(body);
        }
        return new String(head, StandardCharsets.UTF_8)
                + new String(separator, StandardCharsets.UTF_8)
                + new String(body, StandardCharsets.UTF_8);
    }

    private static boolean isGzip(byte[] data) {
        return data.length >= 2 && (data[0] & 0xff) == 0x1f && (data[1] & 0xff) == 0x8b;
    }

    private static byte[] gunzip(byte[] data) throws IOException {
        try (GZIPInputStream in = new GZIPInputStream(new java.io.ByteArrayInputStream(data))) {
            return readAll(in);
        }
    }

    private static int indexOf(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i <= haystack.length - needle.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    private static byte[] readAll(InputStream in) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[8192];
        int read;
        while ((read = in.read(chunk)) != -1) {
            buffer.write(chunk, 0, read);
        }
        return buffer.toByteArray();
    }

    // ------------------------------------------------------------------ 帮助

    private static void printUsage(PrintStream out) {
        out.println("respcheck - HTTP request/response security audit");
        out.println();
        out.println("Usage:");
        out.println("  respcheck --request <file> [--response <file>] [--rules <path>]");
        out.println("  respcheck --request-stdin | --response-stdin [--rules <path>]");
        out.println();
        out.println("Input:");
        out.println("  -r, --request <file>     request message file (UTF-8)");
        out.println("  -s, --response <file>    response message file (UTF-8)");
        out.println("      --request-stdin      read the request message from stdin");
        out.println("      --response-stdin     read the response message from stdin");
        out.println("      --rules <path>       external rule file or directory (merged over built-ins)");
        out.println();
        out.println("Output:");
        out.println("  JSON on stdout.");
        out.println();
        out.println("Exit codes:");
        out.println("  0  scan completed, no findings, no rule errors");
        out.println("  1  scan completed, findings present");
        out.println("  2  usage error or input could not be read");
        out.println("  3  scan completed but rule errors were reported (results incomplete)");
    }

    /**
     * 把 stdout 固定成 UTF-8，避免中文描述在 Windows 控制台按 GBK 输出变成乱码。
     */
    static void forceUtf8Stdout() {
        try {
            System.setOut(new PrintStream(new FileOutputStream(FileDescriptor.out), true, "UTF-8"));
        } catch (UnsupportedEncodingException e) {
            // UTF-8 一定可用，走到这里说明环境异常，忽略即可
        }
    }
}
