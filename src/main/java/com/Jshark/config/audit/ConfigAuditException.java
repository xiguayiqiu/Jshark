package com.Jshark.config.audit;

/**
 * 配置审计异常类
 */
public class ConfigAuditException extends Exception {
    
    public ConfigAuditException() {
        super();
    }
    
    public ConfigAuditException(String message) {
        super(message);
    }
    
    public ConfigAuditException(String message, Throwable cause) {
        super(message, cause);
    }
    
    public ConfigAuditException(Throwable cause) {
        super(cause);
    }
}