package com.Jshark.config.validation;

import com.Jshark.config.RuleConfiguration;

/**
 * 检测功能验证规则
 * 
 * <p>验证检测功能配置的有效性。</p>
 * 
 * @author Jshark Team
 * @version 1.0
 */
public class DetectionFunctionValidationRule implements ValidationRule {
    
    @Override
    public void validate(RuleConfiguration config) throws ValidationException {
        // 验证混合模式配置
        if (config.isHybridMode() && !config.isUseAdvancedDetection()) {
            throw new ValidationException("混合模式需要启用高级检测引擎", 
                ValidationException.ValidationErrorType.FUNCTION_DISABLED);
        }
        
        // 验证机器学习分类器类型
        if (config.isUseAdvancedDetection()) {
            String classifierType = config.getMlClassifierType();
            if (classifierType == null || classifierType.trim().isEmpty()) {
                throw new ValidationException("启用高级检测时必须指定机器学习分类器类型", 
                    ValidationException.ValidationErrorType.FUNCTION_DISABLED);
            }
            
            // 验证分类器类型是否有效
            String[] validClassifiers = {"J48", "RandomForest", "SVM", "NaiveBayes"};
            boolean valid = false;
            for (String validClassifier : validClassifiers) {
                if (validClassifier.equalsIgnoreCase(classifierType)) {
                    valid = true;
                    break;
                }
            }
            
            if (!valid) {
                throw new ValidationException("无效的机器学习分类器类型: " + classifierType + 
                    "，有效值: J48, RandomForest, SVM, NaiveBayes", 
                    ValidationException.ValidationErrorType.FUNCTION_DISABLED);
            }
        }
    }
    
    @Override
    public String getName() {
        return "检测功能验证规则";
    }
    
    @Override
    public String getDescription() {
        return "验证检测功能配置的有效性，确保功能之间的依赖关系正确";
    }
}