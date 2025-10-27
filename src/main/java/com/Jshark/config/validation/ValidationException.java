package com.Jshark.config.validation;

/**
 * 配置验证异常
 * 
 * <p>表示配置验证过程中发生的异常。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class ValidationException extends Exception {
    
    private final ValidationErrorType errorType;
    
    /**
     * 验证错误类型枚举
     */
    public enum ValidationErrorType {
        THRESHOLD_INVALID,
        FUNCTION_DISABLED,
        RULE_INVALID,
        PERFORMANCE_INVALID,
        ALERT_CONFIG_INVALID,
        FORMAT_ERROR,
        OTHER
    }
    
    /**
     * 构造函数
     * 
     * @param message 异常消息
     */
    public ValidationException(String message) {
        super(message);
        this.errorType = ValidationErrorType.OTHER;
    }
    
    /**
     * 构造函数
     * 
     * @param message 异常消息
     * @param cause 异常原因
     */
    public ValidationException(String message, Throwable cause) {
        super(message, cause);
        this.errorType = ValidationErrorType.OTHER;
    }
    
    /**
     * 构造函数
     * 
     * @param message 异常消息
     * @param errorType 错误类型
     */
    public ValidationException(String message, ValidationErrorType errorType) {
        super(message);
        this.errorType = errorType;
    }
    
    /**
     * 构造函数
     * 
     * @param message 异常消息
     * @param cause 异常原因
     * @param errorType 错误类型
     */
    public ValidationException(String message, Throwable cause, ValidationErrorType errorType) {
        super(message, cause);
        this.errorType = errorType;
    }
    
    /**
     * 获取错误类型
     * 
     * @return 错误类型
     */
    public ValidationErrorType getErrorType() {
        return errorType;
    }
    
    /**
     * 获取详细的错误信息
     * 
     * @return 详细错误信息
     */
    public String getDetailedMessage() {
        StringBuilder sb = new StringBuilder();
        sb.append("配置验证错误: ").append(getMessage());
        
        if (errorType != null) {
            sb.append(" [错误类型: ").append(errorType).append("]");
        }
        
        return sb.toString();
    }
}