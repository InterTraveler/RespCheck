package com.intertraveler.respcheck;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 扫描入口。
 *
 * <p>除调用方传错类型外不抛异常：规则加载、正则编译、报文解析的问题都记在
 * {@link ScanResult#getErrors()} 里返回。
 */
public final class RespCheck {

    private RespCheck() {
    }

    /** 用内置规则扫描。 */
    public static ScanResult scan(String request, String response) {
        return scan(request, response, null);
    }

    /**
     * 扫描请求报文和/或响应报文。
     *
     * <p>每次调用都会重新读取规则文件并重新编译正则，外部规则改完立即生效。
     * 同一份规则集要扫很多条报文时，用 {@link #scanner(String)} 摊掉这部分开销。
     *
     * @param request   请求报文原文，可为 null
     * @param response  响应报文原文，可为 null
     * @param rulesPath 外部规则文件或目录，null 表示只用内置规则
     */
    public static ScanResult scan(String request, String response, String rulesPath) {
        return scanner(rulesPath).scan(request, response);
    }

    /** 构建只含内置规则的扫描器，规则集只加载一次。 */
    public static RespScanner scanner() {
        return scanner(null);
    }

    /**
     * 构建扫描器，规则集只加载一次，之后多次扫描不再重新读取规则文件。
     *
     * <p>外部规则文件在构建后被修改不会自动生效，需要重新构建扫描器。
     *
     * @param rulesPath 外部规则文件或目录，null 表示只用内置规则
     */
    public static RespScanner scanner(String rulesPath) {
        List<ScanResult.ScanError> errors = new ArrayList<>();
        List<RuleLoader.CompiledRule> rules =
                Collections.unmodifiableList(RuleLoader.load(rulesPath, errors));
        return new RespScanner(new Engine(rules), errors);
    }
}
