package com.Jshark.config.validation;

import com.Jshark.config.RuleConfiguration;

/**
 * 基础阈值验证规则
 * 
 * <p>验证基础检测阈值的有效性。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class BasicThresholdValidationRule implements ValidationRule {
    
    @Override
    public void validate(RuleConfiguration config) throws ValidationException {
        // 验证端口扫描阈值
        if (config.getPortScanThreshold() <= 0) {
            throw new ValidationException("端口扫描阈值必须大于0", 
                ValidationException.ValidationErrorType.THRESHOLD_INVALID);
        }
        
        // 验证暴力破解阈值
        if (config.getBruteForceThreshold() <= 0) {
            throw new ValidationException("暴力破解阈值必须大于0", 
                ValidationException.ValidationErrorType.THRESHOLD_INVALID);
        }
        
        // 验证DDoS阈值
        if (config.getDdosThreshold() <= 0) {
            throw new ValidationException("DDoS攻击阈值必须大于0", 
                ValidationException.ValidationErrorType.THRESHOLD_INVALID);
        }
        
        // 验证时间窗口
        if (config.getTimeWindowMs() <= 0) {
            throw new ValidationException("检测时间窗口必须大于0", 
                ValidationException.ValidationErrorType.THRESHOLD_INVALID);
        }
        
        // 验证DNS相关阈值
        if (config.getDnsPacketThreshold() <= 0) {
            throw new ValidationException("DNS包阈值必须大于0", 
                ValidationException.ValidationErrorType.THRESHOLD_INVALID);
        }
        
        if (config.getDnsResponseSizeThreshold() <= 0) {
            throw new ValidationException("DNS响应大小阈值必须大于0", 
                ValidationException.ValidationErrorType.THRESHOLD_INVALID);
        }
        
        // 验证数据包大小阈值
        if (config.getLargePacketSizeThreshold() <= 0) {
            throw new ValidationException("大数据包大小阈值必须大于0", 
                ValidationException.ValidationErrorType.THRESHOLD_INVALID);
        }
        
        if (config.getDataTransferThreshold() <= 0) {
            throw new ValidationException("数据传输阈值必须大于0", 
                ValidationException.ValidationErrorType.THRESHOLD_INVALID);
        }
        
        // 验证加密流量阈值
        if (config.getEncryptedPacketThreshold() < 0 || config.getEncryptedPacketThreshold() > 100) {
            throw new ValidationException("加密数据包比例阈值必须在0-100之间", 
                ValidationException.ValidationErrorType.THRESHOLD_INVALID);
        }
    }
    
    @Override
    public String getName() {
        return "基础阈值验证规则";
    }
    
    @Override
    public String getDescription() {
        return "验证基础检测阈值的有效性，确保所有阈值都在合理范围内";
    }
}