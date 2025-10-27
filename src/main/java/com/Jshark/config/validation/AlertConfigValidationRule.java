package com.Jshark.config.validation;

import com.Jshark.config.RuleConfiguration;

/**
 * 告警配置验证规则
 * 
 * <p>验证告警相关配置的有效性，包括告警级别、通知设置等。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class AlertConfigValidationRule implements ValidationRule {
    
    @Override
    public void validate(RuleConfiguration config) throws ValidationException {
        if (config == null) {
            throw new ValidationException("配置对象不能为空");
        }
        
        // 验证告警级别
        if (config.getAlertLevel() == null || config.getAlertLevel().trim().isEmpty()) {
            throw new ValidationException("告警级别不能为空");
        }
        
        String alertLevel = config.getAlertLevel().toLowerCase();
        if (!alertLevel.equals("low") && !alertLevel.equals("medium") && !alertLevel.equals("high")) {
            throw new ValidationException("告警级别必须是low、medium或high");
        }
        
        // 验证告警阈值
        if (config.getAlertThreshold() < 0) {
            throw new ValidationException("告警阈值不能为负数");
        }
        
        if (config.getAlertThreshold() > 100) {
            throw new ValidationException("告警阈值不能超过100");
        }
        
        // 验证通知间隔
        if (config.getNotificationInterval() <= 0) {
            throw new ValidationException("通知间隔必须大于0");
        }
        
        if (config.getNotificationInterval() > 3600) {
            throw new ValidationException("通知间隔不能超过1小时");
        }
        
        // 验证最大告警次数
        if (config.getMaxAlertsPerHour() <= 0) {
            throw new ValidationException("每小时最大告警次数必须大于0");
        }
        
        if (config.getMaxAlertsPerHour() > 1000) {
            throw new ValidationException("每小时最大告警次数不能超过1000");
        }
    }
    
    @Override
    public String getName() {
        return "告警配置验证规则";
    }
    
    @Override
    public String getDescription() {
        return "验证告警相关配置的有效性，包括告警级别、通知设置等";
    }
}