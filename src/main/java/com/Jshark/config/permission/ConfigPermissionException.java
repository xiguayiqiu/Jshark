package com.Jshark.config.permission;

/**
 * 配置权限异常类
 */
public class ConfigPermissionException extends Exception {
    
    /**
     * 默认构造函数
     */
    public ConfigPermissionException() {
        super();
    }
    
    /**
     * 带错误消息的构造函数
     */
    public ConfigPermissionException(String message) {
        super(message);
    }
    
    /**
     * 带错误消息和原因的构造函数
     */
    public ConfigPermissionException(String message, Throwable cause) {
        super(message, cause);
    }
    
    /**
     * 带原因的构造函数
     */
    public ConfigPermissionException(Throwable cause) {
        super(cause);
    }
}