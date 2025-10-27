package com.Jshark.config.validation;

import com.Jshark.config.RuleConfiguration;

/**
 * 性能配置验证规则
 * 
 * <p>验证性能相关配置的有效性，包括线程池大小、超时设置等。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class PerformanceConfigValidationRule implements ValidationRule {
    
    @Override
    public void validate(RuleConfiguration config) throws ValidationException {
        if (config == null) {
            throw new ValidationException("配置对象不能为空");
        }
        
        // 验证线程池大小
        if (config.getThreadPoolSize() <= 0) {
            throw new ValidationException("线程池大小必须大于0");
        }
        
        if (config.getThreadPoolSize() > 100) {
            throw new ValidationException("线程池大小不能超过100");
        }
        
        // 验证超时设置
        if (config.getTimeoutMs() <= 0) {
            throw new ValidationException("超时时间必须大于0");
        }
        
        if (config.getTimeoutMs() > 60000) {
            throw new ValidationException("超时时间不能超过60秒");
        }
        
        // 验证批处理大小
        if (config.getBatchSize() <= 0) {
            throw new ValidationException("批处理大小必须大于0");
        }
        
        if (config.getBatchSize() > 1000) {
            throw new ValidationException("批处理大小不能超过1000");
        }
    }
    
    @Override
    public String getName() {
        return "性能配置验证规则";
    }
    
    @Override
    public String getDescription() {
        return "验证性能相关配置的有效性，包括线程池大小、超时设置等";
    }
}