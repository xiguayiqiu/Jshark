package com.Jshark.config.encryption;

/**
 * 配置加密异常
 * 
 * <p>表示配置加密和解密过程中发生的异常。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class ConfigEncryptionException extends Exception {
    
    /**
     * 默认构造函数
     */
    public ConfigEncryptionException() {
        super();
    }
    
    /**
     * 构造函数，指定错误消息
     * 
     * @param message 错误消息
     */
    public ConfigEncryptionException(String message) {
        super(message);
    }
    
    /**
     * 构造函数，指定错误消息和原因
     * 
     * @param message 错误消息
     * @param cause 原因
     */
    public ConfigEncryptionException(String message, Throwable cause) {
        super(message, cause);
    }
    
    /**
     * 构造函数，指定原因
     * 
     * @param cause 原因
     */
    public ConfigEncryptionException(Throwable cause) {
        super(cause);
    }
}