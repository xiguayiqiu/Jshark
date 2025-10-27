package com.Jshark.config.validation;

import com.Jshark.config.RuleConfiguration;

import java.util.ArrayList;
import java.util.List;
import java.util.logging.Logger;

/**
 * 配置验证器
 * 
 * <p>负责验证网络安全威胁检测配置的有效性和完整性。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class ConfigValidator {
    
    private static final Logger logger = Logger.getLogger(ConfigValidator.class.getName());
    
    private final List<ValidationRule> validationRules;
    
    /**
     * 默认构造函数
     */
    public ConfigValidator() {
        this.validationRules = new ArrayList<>();
        initializeDefaultRules();
    }
    
    /**
     * 构造函数，指定验证规则
     * 
     * @param validationRules 验证规则列表
     */
    public ConfigValidator(List<ValidationRule> validationRules) {
        this.validationRules = new ArrayList<>(validationRules);
    }
    
    /**
     * 验证配置
     * 
     * @param config 配置对象
     * @throws ValidationException 验证异常
     */
    public void validate(RuleConfiguration config) throws ValidationException {
        if (config == null) {
            throw new ValidationException("配置对象不能为空");
        }
        
        List<String> errors = new ArrayList<>();
        
        // 执行所有验证规则
        for (ValidationRule rule : validationRules) {
            try {
                rule.validate(config);
            } catch (ValidationException e) {
                errors.add(e.getMessage());
                logger.warning("配置验证失败: " + e.getMessage());
            }
        }
        
        // 如果有验证错误，抛出异常
        if (!errors.isEmpty()) {
            throw new ValidationException("配置验证失败: " + String.join("; ", errors));
        }
        
        logger.info("配置验证通过");
    }
    
    /**
     * 添加验证规则
     * 
     * @param rule 验证规则
     */
    public void addValidationRule(ValidationRule rule) {
        validationRules.add(rule);
    }
    
    /**
     * 移除验证规则
     * 
     * @param rule 验证规则
     */
    public void removeValidationRule(ValidationRule rule) {
        validationRules.remove(rule);
    }
    
    /**
     * 获取所有验证规则
     * 
     * @return 验证规则列表
     */
    public List<ValidationRule> getValidationRules() {
        return new ArrayList<>(validationRules);
    }
    
    /**
     * 初始化默认验证规则
     */
    private void initializeDefaultRules() {
        // 基础阈值验证规则
        validationRules.add(new BasicThresholdValidationRule());
        
        // 检测功能验证规则
        validationRules.add(new DetectionFunctionValidationRule());
        
        // 自定义规则验证规则
        validationRules.add(new CustomRuleValidationRule());
        
        // 性能配置验证规则
        validationRules.add(new PerformanceConfigValidationRule());
        
        // 告警配置验证规则
        validationRules.add(new AlertConfigValidationRule());
    }
    
    /**
     * 验证配置并返回验证结果
     * 
     * @param config 配置对象
     * @return 验证结果
     */
    public ValidationResult validateWithResult(RuleConfiguration config) {
        ValidationResult result = new ValidationResult();
        
        if (config == null) {
            result.addError("配置对象不能为空");
            return result;
        }
        
        // 执行所有验证规则
        for (ValidationRule rule : validationRules) {
            try {
                rule.validate(config);
                result.addSuccess(rule.getClass().getSimpleName() + " 验证通过");
            } catch (ValidationException e) {
                result.addError(e.getMessage());
            }
        }
        
        return result;
    }
}