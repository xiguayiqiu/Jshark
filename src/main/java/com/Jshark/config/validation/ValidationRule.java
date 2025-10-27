package com.Jshark.config.validation;

import com.Jshark.config.RuleConfiguration;

/**
 * 验证规则接口
 * 
 * <p>定义配置验证的标准接口。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public interface ValidationRule {
    
    /**
     * 验证配置
     * 
     * @param config 配置对象
     * @throws ValidationException 验证异常
     */
    void validate(RuleConfiguration config) throws ValidationException;
    
    /**
     * 获取验证规则名称
     * 
     * @return 规则名称
     */
    String getName();
    
    /**
     * 获取验证规则描述
     * 
     * @return 规则描述
     */
    String getDescription();
}