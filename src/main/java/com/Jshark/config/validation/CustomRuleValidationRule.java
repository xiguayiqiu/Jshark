package com.Jshark.config.validation;

import com.Jshark.config.RuleConfiguration;

/**
 * 自定义规则验证规则
 * 
 * <p>验证自定义规则配置的有效性。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class CustomRuleValidationRule implements ValidationRule {
    
    @Override
    public void validate(RuleConfiguration config) throws ValidationException {
        if (config == null) {
            throw new ValidationException("配置对象不能为空");
        }
        
        // 验证自定义规则列表
        if (config.getCustomRules() == null) {
            throw new ValidationException("自定义规则列表不能为null");
        }
        
        // 验证每个自定义规则
        for (int i = 0; i < config.getCustomRules().size(); i++) {
            var rule = config.getCustomRules().get(i);
            
            if (rule.getName() == null || rule.getName().trim().isEmpty()) {
                throw new ValidationException("自定义规则" + (i + 1) + "的名称不能为空");
            }
            
            if (rule.getPattern() == null || rule.getPattern().trim().isEmpty()) {
                throw new ValidationException("自定义规则" + (i + 1) + "的模式不能为空");
            }
            
            if (rule.getSeverity() == null || rule.getSeverity().trim().isEmpty()) {
                throw new ValidationException("自定义规则" + (i + 1) + "的严重性不能为空");
            }
            
            String severity = rule.getSeverity().toLowerCase();
            if (!severity.equals("low") && !severity.equals("medium") && !severity.equals("high")) {
                throw new ValidationException("自定义规则" + (i + 1) + "的严重性必须是low、medium或high");
            }
        }
    }
    
    @Override
    public String getName() {
        return "自定义规则验证规则";
    }
    
    @Override
    public String getDescription() {
        return "验证自定义规则配置的有效性，确保规则名称、模式和严重性设置正确";
    }
}