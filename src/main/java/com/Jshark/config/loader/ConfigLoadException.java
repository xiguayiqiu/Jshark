package com.Jshark.config.loader;

/**
 * 配置加载异常
 * 
 * <p>表示配置加载过程中发生的异常。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class ConfigLoadException extends Exception {
    
    private final String configPath;
    private final ErrorType errorType;
    
    /**
     * 错误类型枚举
     */
    public enum ErrorType {
        FILE_NOT_FOUND,
        PARSE_ERROR,
        VALIDATION_ERROR,
        IO_ERROR,
        UNSUPPORTED_FORMAT,
        OTHER
    }
    
    /**
     * 构造函数
     * 
     * @param message 异常消息
     */
    public ConfigLoadException(String message) {
        super(message);
        this.configPath = null;
        this.errorType = ErrorType.OTHER;
    }
    
    /**
     * 构造函数
     * 
     * @param message 异常消息
     * @param cause 异常原因
     */
    public ConfigLoadException(String message, Throwable cause) {
        super(message, cause);
        this.configPath = null;
        this.errorType = ErrorType.OTHER;
    }
    
    /**
     * 构造函数
     * 
     * @param message 异常消息
     * @param configPath 配置路径
     * @param errorType 错误类型
     */
    public ConfigLoadException(String message, String configPath, ErrorType errorType) {
        super(message);
        this.configPath = configPath;
        this.errorType = errorType;
    }
    
    /**
     * 构造函数
     * 
     * @param message 异常消息
     * @param cause 异常原因
     * @param configPath 配置路径
     * @param errorType 错误类型
     */
    public ConfigLoadException(String message, Throwable cause, String configPath, ErrorType errorType) {
        super(message, cause);
        this.configPath = configPath;
        this.errorType = errorType;
    }
    
    /**
     * 获取配置路径
     * 
     * @return 配置路径
     */
    public String getConfigPath() {
        return configPath;
    }
    
    /**
     * 获取错误类型
     * 
     * @return 错误类型
     */
    public ErrorType getErrorType() {
        return errorType;
    }
    
    /**
     * 获取详细的错误信息
     * 
     * @return 详细错误信息
     */
    public String getDetailedMessage() {
        StringBuilder sb = new StringBuilder();
        sb.append("配置加载错误: ").append(getMessage());
        
        if (configPath != null) {
            sb.append(" [配置路径: ").append(configPath).append("]");
        }
        
        if (errorType != null) {
            sb.append(" [错误类型: ").append(errorType).append("]");
        }
        
        return sb.toString();
    }
}