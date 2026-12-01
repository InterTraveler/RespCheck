package com.intertraveler.respcheck;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * 可复用的扫描器：规则集在构建时加载一次，之后多次扫描不再重新加载。
 *
 * <p>{@link RespCheck#scan(String, String, String)} 每次调用都会重新读取规则文件并重新编译正则，
 * 适合「改一次规则扫一次」的场景；同一份规则集要扫很多条报文时，用本类把加载成本摊掉。
 *
 * <p>实例不可变，线程安全：持有的规则与正则加载后不再变化，扫描过程中的中间状态都在方法局部，
 * 因此一个实例可以安全地交给多个线程共用。
 *
 * <p>外部规则文件在构建后被修改不会自动生效，需要重新构建扫描器。本类不支持热更新。
 */
public final class RespScanner {

    /** 匹配引擎，持有加载期已编译好的规则集。 */
    private final Engine engine;

    /** 构建期产生的加载、校验、编译错误，每次扫描都原样带进结果。 */
    private final List<ScanResult.ScanError> errors;

    RespScanner(Engine engine, List<ScanResult.ScanError> errors) {
        this.engine = engine;
        this.errors = Collections.unmodifiableList(new ArrayList<ScanResult.ScanError>(errors));
    }

    /**
     * 扫描请求报文和/或响应报文。
     *
     * @param request  请求报文原文，可为 null
     * @param response 响应报文原文，可为 null
     * @return 命中结果，构建期产生的规则错误也在 {@link ScanResult#getErrors()} 里
     */
    public ScanResult scan(String request, String response) {
        return new ScanResult(engine.scan(request, response), errors);
    }
}
