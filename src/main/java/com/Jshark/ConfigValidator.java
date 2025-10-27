package com.Jshark;

import com.Jshark.config.RuleConfiguration;
import java.util.ArrayList;
import java.util.List;
import java.util.logging.Logger;

/**
 * Configuration Validator - Validates configuration values and provides error messages
 */
public class ConfigValidator {
    private static final Logger logger = Logger.getLogger(ConfigValidator.class.getName());
    
    /**
     * Validate configuration values
     * @param config Configuration object to validate
     * @return List of validation errors, empty if valid
     */
    public static List<String> validateConfig(RuleConfiguration config) {
        List<String> errors = new ArrayList<>();
        
        // Validate port scan threshold
        if (config.getPortScanThreshold() < 1 || config.getPortScanThreshold() > 100) {
            errors.add("端口扫描阈值必须在1-100之间，当前值: " + config.getPortScanThreshold());
        }
        
        // Validate brute force threshold
        if (config.getBruteForceThreshold() < 1 || config.getBruteForceThreshold() > 50) {
            errors.add("暴力破解阈值必须在1-50之间，当前值: " + config.getBruteForceThreshold());
        }
        
        // Validate DDoS threshold
        if (config.getDdosThreshold() < 10 || config.getDdosThreshold() > 1000) {
            errors.add("DDoS攻击阈值必须在10-1000之间，当前值: " + config.getDdosThreshold());
        }
        
        // Validate time window
        if (config.getTimeWindowMs() < 1000 || config.getTimeWindowMs() > 300000) {
            errors.add("时间窗口必须在1000-300000毫秒之间，当前值: " + config.getTimeWindowMs());
        }
        
        // Validate DNS packet threshold
        if (config.getDnsPacketThreshold() < 1 || config.getDnsPacketThreshold() > 100) {
            errors.add("DNS包阈值必须在1-100之间，当前值: " + config.getDnsPacketThreshold());
        }
        
        // Validate DNS response size threshold
        if (config.getDnsResponseSizeThreshold() < 100 || config.getDnsResponseSizeThreshold() > 10000) {
            errors.add("DNS响应大小阈值必须在100-10000之间，当前值: " + config.getDnsResponseSizeThreshold());
        }
        
        // Validate large packet size threshold
        if (config.getLargePacketSizeThreshold() < 1000 || config.getLargePacketSizeThreshold() > 10000) {
            errors.add("大数据包阈值必须在1000-10000之间，当前值: " + config.getLargePacketSizeThreshold());
        }
        
        // Validate data transfer threshold
        if (config.getDataTransferThreshold() < 10000 || config.getDataTransferThreshold() > 10000000) {
            errors.add("数据传输阈值必须在10000-10000000之间，当前值: " + config.getDataTransferThreshold());
        }
        
        // Validate encrypted packet threshold
        if (config.getEncryptedPacketThreshold() < 1 || config.getEncryptedPacketThreshold() > 50) {
            errors.add("加密包阈值必须在1-50之间，当前值: " + config.getEncryptedPacketThreshold());
        }
        
        // Validate ML classifier type
        String mlClassifier = config.getMlClassifierType();
        if (mlClassifier == null || mlClassifier.trim().isEmpty()) {
            errors.add("机器学习分类器类型不能为空");
        } else if (!mlClassifier.equals("J48") && !mlClassifier.equals("RandomForest") && 
                   !mlClassifier.equals("SVM") && !mlClassifier.equals("NaiveBayes")) {
            errors.add("机器学习分类器类型必须是J48、RandomForest、SVM或NaiveBayes，当前值: " + mlClassifier);
        }
        
        // Check if at least one detection is enabled
        if (!config.isEnablePortScanDetection() && !config.isEnableBruteForceDetection() && 
            !config.isEnableDDoSDetection() && !config.isEnableReflectionDetection() && 
            !config.isEnableInjectionDetection() && !config.isEnableDataTheftDetection() && 
            !config.isEnableRansomwareDetection()) {
            errors.add("至少需要启用一种检测规则");
        }
        
        if (!errors.isEmpty()) {
            logger.warning("配置验证失败，发现 " + errors.size() + " 个错误");
        } else {
            logger.info("配置验证通过");
        }
        
        return errors;
    }
    
    /**
     * Validate individual string value for integer conversion
     * @param value String value to validate
     * @param fieldName Field name for error message
     * @param min Minimum value
     * @param max Maximum value
     * @return Validation error message, null if valid
     */
    public static String validateInteger(String value, String fieldName, int min, int max) {
        if (value == null || value.trim().isEmpty()) {
            return fieldName + "不能为空";
        }
        
        try {
            int intValue = Integer.parseInt(value.trim());
            if (intValue < min || intValue > max) {
                return fieldName + "必须在" + min + "-" + max + "之间，当前值: " + intValue;
            }
        } catch (NumberFormatException e) {
            return fieldName + "必须是有效的整数，当前值: " + value;
        }
        
        return null;
    }
    
    /**
     * Validate individual string value for long conversion
     * @param value String value to validate
     * @param fieldName Field name for error message
     * @param min Minimum value
     * @param max Maximum value
     * @return Validation error message, null if valid
     */
    public static String validateLong(String value, String fieldName, long min, long max) {
        if (value == null || value.trim().isEmpty()) {
            return fieldName + "不能为空";
        }
        
        try {
            long longValue = Long.parseLong(value.trim());
            if (longValue < min || longValue > max) {
                return fieldName + "必须在" + min + "-" + max + "之间，当前值: " + longValue;
            }
        } catch (NumberFormatException e) {
            return fieldName + "必须是有效的整数，当前值: " + value;
        }
        
        return null;
    }
}