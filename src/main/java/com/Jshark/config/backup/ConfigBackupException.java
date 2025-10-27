package com.Jshark.config.backup;

/**
 * 配置备份异常
 * 
 * <p>表示配置备份和恢复过程中发生的异常。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class ConfigBackupException extends Exception {
    
    /**
     * 默认构造函数
     */
    public ConfigBackupException() {
        super();
    }
    
    /**
     * 构造函数，指定错误消息
     * 
     * @param message 错误消息
     */
    public ConfigBackupException(String message) {
        super(message);
    }
    
    /**
     * 构造函数，指定错误消息和原因
     * 
     * @param message 错误消息
     * @param cause 原因
     */
    public ConfigBackupException(String message, Throwable cause) {
        super(message, cause);
    }
    
    /**
     * 构造函数，指定原因
     * 
     * @param cause 原因
     */
    public ConfigBackupException(Throwable cause) {
        super(cause);
    }
}