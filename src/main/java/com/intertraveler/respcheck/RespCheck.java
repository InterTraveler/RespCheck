package com.intertraveler.respcheck;

import java.util.ArrayList;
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
     * @param request   请求报文原文，可为 null
     * @param response  响应报文原文，可为 null
     * @param rulesPath 外部规则文件或目录，null 表示只用内置规则
     */
    public static ScanResult scan(String request, String response, String rulesPath) {
        List<ScanResult.ScanError> errors = new ArrayList<>();
        List<RuleLoader.CompiledRule> rules = RuleLoader.load(rulesPath, errors);
        return new ScanResult(new Engine(rules).scan(request, response), errors);
    }
}
